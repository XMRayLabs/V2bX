package node

import (
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/task"
	vCore "github.com/InazumaV/V2bX/core"
	"github.com/InazumaV/V2bX/limiter"
	log "github.com/sirupsen/logrus"
)

func (c *Controller) startTasks(node *panel.NodeInfo) {
	// fetch node info task
	c.nodeInfoMonitorPeriodic = &task.Task{
		Interval: node.PullInterval,
		Execute:  c.nodeInfoMonitor,
	}
	// fetch user list task
	c.userReportPeriodic = &task.Task{
		Interval: node.PushInterval,
		Execute:  c.reportUserTrafficTask,
	}
	log.WithField("tag", c.tag).Info("Start monitor node status")
	// delay to start nodeInfoMonitor
	_ = c.nodeInfoMonitorPeriodic.Start(false)
	log.WithField("tag", c.tag).Info("Start report node status")
	_ = c.userReportPeriodic.Start(false)
	if node.Security == panel.Tls {
		switch c.CertConfig.CertMode {
		case "none", "", "file", "self":
		default:
			c.renewCertPeriodic = &task.Task{
				Interval: time.Hour * 24,
				Execute:  c.renewCertTask,
			}
			log.WithField("tag", c.tag).Info("Start renew cert")
			// delay to start renewCert
			_ = c.renewCertPeriodic.Start(true)
		}
	}
	if c.LimitConfig.EnableDynamicSpeedLimit {
		c.traffic = make(map[string]int64)
		c.dynamicSpeedLimitPeriodic = &task.Task{
			Interval: time.Duration(c.LimitConfig.DynamicSpeedLimitConfig.Periodic) * time.Second,
			Execute:  c.SpeedChecker,
		}
		log.Printf("[%s: %d] Start dynamic speed limit", c.apiClient.NodeType, c.apiClient.NodeId)
	}
}

func (c *Controller) nodeInfoMonitor() (err error) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	applied := false
	defer func() {
		if !applied {
			c.apiClient.InvalidateSyncCache()
		}
	}()
	// get node info
	newN, err := c.apiClient.GetNodeInfo()
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("Get node info failed")
		return nil
	}
	// get user info
	newU, err := c.apiClient.GetUserList()
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("Get user list failed")
		return nil
	}
	// get user alive
	newA, err := c.apiClient.GetUserAlive()
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("Get alive list failed")
		return nil
	}
	if newN != nil && !c.offline && reflect.DeepEqual(newN, c.info) {
		// Same configuration as the running node (typically a full response
		// after InvalidateSyncCache): do not restart the inbound and drop
		// every connection, only sync users below.
		newN = nil
	}
	if newN != nil {
		users := newU
		if users == nil {
			users = c.userList
		}
		if err := c.reloadNode(newN, users, newA); err != nil {
			log.WithError(err).WithField("tag", c.tag).Error("Node reload failed")
			return nil
		}
		c.nodeInfoMonitorPeriodic.SetInterval(newN.PullInterval)
		c.userReportPeriodic.SetInterval(newN.PushInterval)
		applied = true
		return nil
	}
	// update alive list
	if newA != nil {
		c.limiter.SetAlive(newA)
	}
	// node no changed, check users
	if newU == nil {
		applied = true
		return nil
	}
	deleted, added := compareUserList(c.userList, newU)
	if len(deleted) > 0 {
		// have deleted users
		err = c.server.DelUsers(deleted, c.tag, c.info)
		if err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Error("Delete users failed")
			return nil
		}
	}
	if len(added) > 0 {
		// have added users
		_, err = c.server.AddUsers(&vCore.AddUsersParams{
			Tag:      c.tag,
			NodeInfo: c.info,
			Users:    added,
		})
		if err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Error("Add users failed")
			return nil
		}
	}
	if len(added) > 0 || len(deleted) > 0 {
		// update Limiter
		c.limiter.UpdateUser(c.tag, added, deleted)
		if err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Error("limiter users failed")
			return nil
		}
		// clear traffic record
		if c.LimitConfig.EnableDynamicSpeedLimit {
			for i := range deleted {
				delete(c.traffic, deleted[i].Uuid)
			}
		}
	}
	applied = true
	c.userList = newU
	if len(added)+len(deleted) != 0 {
		log.WithField("tag", c.tag).
			Infof("%d user deleted, %d user added", len(deleted), len(added))
	}
	return nil
}

// reloadNode keeps the active configuration until the candidate and its users start.
func (c *Controller) reloadNode(next *panel.NodeInfo, users []panel.UserInfo, alive map[int]int) error {
	var rules limiter.Limiter
	if err := rules.UpdateRule(&next.Rules); err != nil {
		return err
	}
	if next.Security == panel.Tls {
		if err := c.requestCert(); err != nil {
			return err
		}
	}
	oldTag := c.tag
	tag := c.Options.Name
	if tag == "" {
		tag = c.buildNodeTag(next)
	}
	start := func(tag string, n *panel.NodeInfo, u []panel.UserInfo) error {
		if err := c.server.AddNode(tag, n, c.Options); err != nil {
			return err
		}
		if len(u) > 0 {
			if _, err := c.server.AddUsers(&vCore.AddUsersParams{Tag: tag, NodeInfo: n, Users: u}); err != nil {
				return errors.Join(err, c.server.DelNode(tag))
			}
		}
		return nil
	}
	if !c.offline {
		if err := c.server.DelNode(oldTag); err != nil {
			// The old inbound may already be (partly) gone. Retrying DelNode on
			// every poll would keep the node down forever; consider it offline
			// and try to start the new configuration.
			log.WithError(err).WithField("tag", oldTag).Warn("Delete old node failed, starting the new one anyway")
			c.offline = true
		}
	}
	if err := start(tag, next, users); err != nil {
		restore := start(oldTag, c.info, c.userList)
		c.offline = restore != nil
		if restore != nil {
			return errors.Join(err, fmt.Errorf("restore previous node: %w", restore))
		}
		return err
	}
	c.offline = false
	if tag != oldTag {
		limiter.DeleteLimiter(oldTag)
	}
	c.limiter = limiter.AddLimiter(tag, &c.LimitConfig, users, alive)
	_ = c.limiter.UpdateRule(&next.Rules)
	c.tag = tag
	c.info = next
	c.userList = users
	c.aliveMap = alive
	return nil
}

func (c *Controller) SpeedChecker() error {
	for u, t := range c.traffic {
		if t >= c.LimitConfig.DynamicSpeedLimitConfig.Traffic {
			err := c.limiter.UpdateDynamicSpeedLimit(c.tag, u,
				c.LimitConfig.DynamicSpeedLimitConfig.SpeedLimit,
				time.Now().Add(time.Duration(c.LimitConfig.DynamicSpeedLimitConfig.ExpireTime)*time.Minute))
			log.WithField("err", err).Error("Update dynamic speed limit failed")
			delete(c.traffic, u)
		}
	}
	return nil
}
