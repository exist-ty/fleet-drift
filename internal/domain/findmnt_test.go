package domain

import (
	"slices"
	"testing"
)

func TestParseFindmntOvermountedKeepsTopMost(t *testing.T) {
	raw := "" +
		"/ /dev/sda1 ext4 rw,relatime\n" +
		"/proc/sys/fs/binfmt_misc systemd-1 autofs rw,relatime\n" +
		"/proc/sys/fs/binfmt_misc binfmt_misc binfmt_misc rw,nosuid,nodev,noexec,relatime\n"

	got, err := ParseFindmnt(raw, nil, nil)
	if err != nil {
		t.Fatalf("ParseFindmnt: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 deduplicated mounts, got %+v", got)
	}
	if got[0].Target != "/" || got[0].Source != "/dev/sda1" {
		t.Fatalf("unexpected first mount: %+v", got[0])
	}
	if got[1].Target != "/proc/sys/fs/binfmt_misc" || got[1].Source != "binfmt_misc" || got[1].FSType != "binfmt_misc" {
		t.Fatalf("expected top-most binfmt_misc mount, got %+v", got[1])
	}
	wantOpts := []string{"nodev", "noexec", "nosuid", "relatime", "rw"}
	if !slices.Equal(got[1].Options, wantOpts) {
		t.Fatalf("unexpected options: got %v want %v", got[1].Options, wantOpts)
	}
}
