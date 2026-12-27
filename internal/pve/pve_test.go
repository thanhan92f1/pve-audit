package pve

import (
	"encoding/json"
	"testing"
)

func TestParsePropertyString(t *testing.T) {
	got := ParsePropertyString("local-lvm:vm-100-disk-0,Discard=on, iothread=1 ,size=32G,,", "file")
	want := map[string]string{"file": "local-lvm:vm-100-disk-0", "discard": "on", "iothread": "1", "size": "32G"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if m := ParsePropertyString("enabled=1,fstrim_cloned_disks=1", "enabled"); m["enabled"] != "1" {
		t.Errorf("explicit key: %v", m)
	}
	if m := ParsePropertyString("1", "enabled"); m["enabled"] != "1" {
		t.Errorf("default key: %v", m)
	}
	if m := ParsePropertyString("", "file"); len(m) != 0 {
		t.Errorf("empty: %v", m)
	}
}

func TestParseBool(t *testing.T) {
	for _, s := range []string{"1", "on", "YES", "true"} {
		if v, ok := ParseBool(s); !v || !ok {
			t.Errorf("ParseBool(%q) = %v %v", s, v, ok)
		}
	}
	for _, s := range []string{"0", "off", "no", "False"} {
		if v, ok := ParseBool(s); v || !ok {
			t.Errorf("ParseBool(%q) = %v %v", s, v, ok)
		}
	}
	if _, ok := ParseBool("maybe"); ok {
		t.Error("ParseBool(maybe) ok")
	}
}

func TestVolumeStorage(t *testing.T) {
	cases := map[string]string{
		"local-lvm:vm-100-disk-0":          "local-lvm",
		"ceph:base-9000-disk-0/vm-1-disk0": "ceph",
		"/dev/disk/by-id/ata-SSD":          "",
		"none":                             "",
	}
	for in, want := range cases {
		if got := VolumeStorage(in); got != want {
			t.Errorf("VolumeStorage(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestConfigUnmarshalNormalisesValues(t *testing.T) {
	var c Config
	in := `{"cores":4,"memory":"8192","protection":true,"balloon":0,"ratio":1.5,"big":12345678901,"nothing":null,"list":[1,2]}`
	if err := json.Unmarshal([]byte(in), &c); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"cores": "4", "memory": "8192", "protection": "1", "balloon": "0", "ratio": "1.5", "big": "12345678901", "list": "[1,2]"}
	for k, v := range want {
		if c[k] != v {
			t.Errorf("%s = %q, want %q", k, c[k], v)
		}
	}
	if _, ok := c["nothing"]; ok {
		t.Error("null values must be dropped")
	}
}

func TestResourceHelpers(t *testing.T) {
	r := Resource{Type: "qemu", VMID: 100, Name: "web01", Tags: "prod;Web, db"}
	if r.Label() != "qemu/100 (web01)" {
		t.Errorf("Label = %q", r.Label())
	}
	if !r.HasTag("web") || !r.HasTag("db") || r.HasTag("dev") {
		t.Errorf("tags = %v", r.TagList())
	}
	s := Resource{Type: "storage", Storage: "local", Content: "iso, backup,vztmpl"}
	if !s.HasContent("backup") || s.HasContent("images") || s.Label() != "storage/local" {
		t.Errorf("storage helpers wrong")
	}
	if id, ok := (HAResource{SID: "ct:200"}).VMID(); !ok || id != 200 {
		t.Errorf("HA VMID = %d %v", id, ok)
	}
	if _, ok := (HAResource{SID: "vm:abc"}).VMID(); ok {
		t.Error("bad sid parsed")
	}
}

func TestStandardRepositoryEnabled(t *testing.T) {
	var repos Repositories
	in := `{"standard-repos":[{"handle":"enterprise","name":"Enterprise","status":1},{"handle":"no-subscription","name":"No-Subscription"},{"handle":"test","status":0}]}`
	if err := json.Unmarshal([]byte(in), &repos); err != nil {
		t.Fatal(err)
	}
	if !repos.StandardRepos[0].Enabled() || repos.StandardRepos[1].Enabled() || repos.StandardRepos[2].Enabled() {
		t.Errorf("Enabled() wrong: %+v", repos.StandardRepos)
	}
}
