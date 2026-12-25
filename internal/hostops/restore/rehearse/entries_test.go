package rehearse

import "github.com/Kup1ng/CtrlZ-Panel/internal/secret"

// entriesOf is a secrets object's entries as SecretsSet holds them, made from the plain byte strings a test writes.
func entriesOf(m map[string][]byte) map[string]secret.Bytes {
	out := make(map[string]secret.Bytes, len(m))
	for name, b := range m {
		out[name] = secret.NewBytes(b)
	}
	return out
}
