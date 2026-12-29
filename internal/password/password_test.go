package password

import "testing"

func TestPassword(t *testing.T) {
	h, err := Hash("correct horse battery")
	if err != nil || !Valid(h) || !Verify(h, "correct horse battery") || Verify(h, "wrong horse battery") {
		t.Fatal("hash round trip failed", err)
	}
	if _, err := Hash("short"); err == nil {
		t.Error("short password accepted")
	}
	for _, bad := range []string{"", "plaintext", "pbkdf2-sha256$1$AAAAAAAAAAAAAAAAAAAAAA$" + h[len(h)-43:]} {
		if Valid(bad) || Verify(bad, "correct horse battery") {
			t.Errorf("accepted %q", bad)
		}
	}
}
