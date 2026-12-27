package pve

import "strings"

// ParsePropertyString parses a Proxmox property string such as
// "local-lvm:vm-100-disk-0,discard=on,size=32G". A leading item without "="
// is stored under defaultKey. Keys are lower-cased; values are kept verbatim.
func ParsePropertyString(s, defaultKey string) map[string]string {
	out := map[string]string{}
	for i, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		k, v, ok := strings.Cut(item, "=")
		if !ok {
			if i == 0 && defaultKey != "" {
				out[defaultKey] = item
			}
			continue
		}
		out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return out
}

// ParseBool parses the boolean spellings Proxmox accepts: 1/0, on/off,
// yes/no and true/false. ok is false for anything else, including "".
func ParseBool(s string) (value, ok bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "on", "yes", "true":
		return true, true
	case "0", "off", "no", "false":
		return false, true
	}
	return false, false
}

// VolumeStorage returns the storage id of a volume id such as
// "local-lvm:vm-100-disk-0", or "" for absolute paths and "none".
func VolumeStorage(volid string) string {
	if strings.HasPrefix(volid, "/") {
		return ""
	}
	storage, _, ok := strings.Cut(volid, ":")
	if !ok {
		return ""
	}
	return storage
}
