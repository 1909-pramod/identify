package models

import "time"

type Identity struct {
    ID uint `gorm:"primaryKey"`

    PrimaryIdentifier   string
    IdentifierGroupName string
    IdentifierGroupType string
    UserType            string

    CreatedAt time.Time
    UpdatedAt time.Time
    ExpiryAt  *time.Time
}