package apiclient

import (
	"bytes"
	"fmt"
	"strconv"
)

// Int is an integer that the Proxmox APIs may encode as a JSON number, a
// numeric string or a boolean. Older releases are not consistent about this.
type Int int64

// UnmarshalJSON implements json.Unmarshaler.
func (i *Int) UnmarshalJSON(b []byte) error {
	s := string(bytes.TrimSpace(b))
	switch s {
	case "null", `""`, "false":
		*i = 0
		return nil
	case "true":
		*i = 1
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		*i = Int(n)
		return nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("cannot decode %s as an integer", b)
	}
	*i = Int(f)
	return nil
}
