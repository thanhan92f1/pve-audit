package pbs

import (
	"testing"
	"time"
)

func TestVerificationStartTime(t *testing.T) {
	v := Verification{State: "ok", UPID: `UPID:pbs1:000004D2:00001A2B:00000005:69678540:verificationjob:main\x3av-3fb1a2c8-1234:root@pam:`}
	got, ok := v.StartTime()
	if !ok || !got.Equal(time.Unix(1768392000, 0)) {
		t.Fatalf("StartTime = %v %v", got, ok)
	}
	for _, upid := range []string{"", "UPID:pbs1:1:2", "TASK:a:b:c:d:e:f:g:h:", "UPID:pbs1:1:2:3:zz:verify:x:root@pam:"} {
		if _, ok := (Verification{UPID: upid}).StartTime(); ok {
			t.Errorf("UPID %q parsed", upid)
		}
	}
}
