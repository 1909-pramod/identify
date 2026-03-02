package auth

import (
	"errors"
	"strings"
	"time"

	"identify/database"
	"identify/models"
)

func ResolveIdentityFromCredential(t models.CredentialType, value string) (*models.Identity, error) {

	var cred models.Credential

	err := database.DB.Preload("Identity").
		Where("type = ? AND value = ?", t, value).
		First(&cred).Error

	if err != nil {
		return nil, errors.New("credential not found")
	}

	if cred.ExpiryAt != nil && cred.ExpiryAt.Before(time.Now()) {
		return nil, errors.New("credential expired")
	}

	return &cred.Identity, nil
}

func ResolveIdentityFromHeader(header string) (*models.Identity, error) {

	if strings.HasPrefix(header, "Bearer ") {
		return ResolveIdentityFromCredential(models.CredentialJWT, strings.TrimPrefix(header, "Bearer "))
	}

	if strings.HasPrefix(header, "ApiKey ") {
		return ResolveIdentityFromCredential(models.CredentialAPIKey, strings.TrimPrefix(header, "ApiKey "))
	}

	if strings.HasPrefix(header, "Session ") {
		return ResolveIdentityFromCredential(models.CredentialSession, strings.TrimPrefix(header, "Session "))
	}

	if strings.HasPrefix(header, "Basic ") {
		return ResolveIdentityFromCredential(models.CredentialBasic, strings.TrimPrefix(header, "Basic "))
	}

	return nil, errors.New("unsupported auth type")
}
