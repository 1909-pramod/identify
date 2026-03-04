// seed creates 10 users in the database pointed to by DB_DRIVER / DATABASE_URL.
// It auto-migrates the schema, so it is safe to run against an empty or
// existing database — existing users are skipped (their username already
// occupies the unique index on credentials.value).
//
// Usage:
//
//	# SQLite (default — reads .env if you source it first)
//	go run ./scripts/seed
//
//	# Postgres
//	DB_DRIVER=postgres DATABASE_URL="host=localhost user=identify password=secret dbname=identify port=5432 sslmode=disable" \
//	  go run ./scripts/seed
//
// Generated users:
//
//	username: user01 … user10
//	password: pass01 … pass10
package main

import (
	"fmt"
	"identify/config"
	"identify/models"
	"log"
	"os"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func main() {
	cfg := config.C

	db, err := openDB(cfg.DBDriver, cfg.DatabaseURL)
	if err != nil {
		fatalf("open db: %v", err)
	}

	if err := db.AutoMigrate(&models.Identity{}, &models.Credential{}, &models.ProviderLink{}); err != nil {
		fatalf("migrate: %v", err)
	}

	fmt.Printf("Seeding 10 users into %s (%s)\n\n", cfg.DBDriver, cfg.DatabaseURL)

	created, skipped := 0, 0
	for i := 1; i <= 10; i++ {
		username := fmt.Sprintf("user%02d", i)
		password := fmt.Sprintf("pass%02d", i)

		// Skip if the credential already exists (unique constraint on value).
		var existing models.Credential
		if err := db.Where("type = ? AND value = ?", models.CredentialBasic, username).First(&existing).Error; err == nil {
			fmt.Printf("  SKIP  %-10s (already exists)\n", username)
			skipped++
			continue
		}

		identity := models.Identity{PrimaryIdentifier: username}
		if err := db.Create(&identity).Error; err != nil {
			fmt.Fprintf(os.Stderr, "  ERR   %-10s identity: %v\n", username, err)
			continue
		}

		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  ERR   %-10s bcrypt: %v\n", username, err)
			continue
		}

		cred := models.Credential{
			Type:       models.CredentialBasic,
			Value:      username,
			Secret:     string(hash),
			IdentityID: identity.ID,
		}
		if err := db.Create(&cred).Error; err != nil {
			fmt.Fprintf(os.Stderr, "  ERR   %-10s credential: %v\n", username, err)
			continue
		}

		fmt.Printf("  OK    %-10s  password: %s\n", username, password)
		created++
	}

	fmt.Printf("\nDone — %d created, %d skipped\n", created, skipped)
}

func openDB(driver, dsn string) (*gorm.DB, error) {
	gcfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}
	switch driver {
	case "sqlite":
		return gorm.Open(sqlite.Open(dsn), gcfg)
	case "postgres":
		return gorm.Open(postgres.Open(dsn), gcfg)
	default:
		return nil, fmt.Errorf("unsupported DB_DRIVER %q — use \"sqlite\" or \"postgres\"", driver)
	}
}

func fatalf(format string, args ...any) {
	log.Fatalf("seed: "+format, args...)
}
