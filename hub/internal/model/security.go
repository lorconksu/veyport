package model

type EffectiveCapabilities struct {
	UserID       string   `json:"user_id"`
	PersonID     string   `json:"person_id"`
	Roles        []Role   `json:"roles"`
	Capabilities []string `json:"capabilities"`
}

func (e EffectiveCapabilities) Can(capability string) bool {
	for _, c := range e.Capabilities {
		if c == capability {
			return true
		}
	}
	return false
}
func (e EffectiveCapabilities) HasRole(role Role) bool {
	for _, r := range e.Roles {
		if r == role {
			return true
		}
	}
	return false
}
