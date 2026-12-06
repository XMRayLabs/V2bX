package qpack

import (
	"errors"
	upstream "github.com/InazumaV/V2bX/deps/qpack"
	"io"
)

type HeaderField = upstream.HeaderField
type Encoder = upstream.Encoder
type DecodeFunc = upstream.DecodeFunc

var NewEncoder = upstream.NewEncoder

type Decoder struct{ *upstream.Decoder }

// The older sing-box HTTP/3 implementation passes a no-op callback and uses DecodeFull.
func NewDecoder(_ ...func(HeaderField)) *Decoder { return &Decoder{upstream.NewDecoder()} }
func (d *Decoder) DecodeFull(b []byte) ([]HeaderField, error) {
	var fields []HeaderField
	next := d.Decode(b)
	for {
		f, err := next()
		if errors.Is(err, io.EOF) {
			return fields, nil
		}
		if err != nil {
			return nil, err
		}
		fields = append(fields, f)
	}
}
