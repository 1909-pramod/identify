package models

import "time"

type CredentialType string

const (
    CredentialJWT     CredentialType = "jwt"
    CredentialSession CredentialType = "session"
    CredentialAPIKey  CredentialType = "apikey"
    CredentialBasic   CredentialType = "basic"
)

type Credential struct {
    ID uint `gorm:"primaryKey"`

    Type  CredentialType `gorm:"index"`
    Value string         `gorm:"uniqueIndex"`

    IdentityID uint
    Identity   Identity

    ExpiryAt  *time.Time
    CreatedAt time.Time
}