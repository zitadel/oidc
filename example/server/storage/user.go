package storage

import (
	"crypto/rsa"
	"encoding/json"
	"os"
	"strings"
	"time"

	"golang.org/x/text/language"

	"github.com/zitadel/oidc/v3/pkg/oidc"
)

const (
	// ServiceUserID is the ID of the service user.
	ServiceUserID = "service"
	// ServiceUserKeyID is the key ID of the service user.
	ServiceUserKeyID = "key1"
)

type User struct {
	ID                string
	Username          string
	Password          string
	FirstName         string
	LastName          string
	Email             string
	EmailVerified     bool
	Phone             string
	PhoneVerified     bool
	PreferredLanguage language.Tag
	IsAdmin           bool

	// The following fields are optional. Claims without a value are not returned.
	MiddleName string
	Nickname   string
	Profile    string
	Picture    string
	Website    string
	Gender     oidc.Gender
	Birthdate  string // YYYY-MM-DD
	Zoneinfo   string
	UpdatedAt  time.Time
	Address    *oidc.UserInfoAddress
}

type Service struct {
	keys map[string]*rsa.PublicKey
}

type UserStore interface {
	GetUserByID(string) *User
	GetUserByUsername(string) *User
	ExampleClientID() string
}

type userStore struct {
	users map[string]*User
}

func StoreFromFile(path string) (UserStore, error) {
	users := map[string]*User{}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &users); err != nil {
		return nil, err
	}
	return userStore{users}, nil
}

func NewUserStore(issuer string) UserStore {
	hostname := strings.Split(strings.Split(issuer, "://")[1], ":")[0]
	return userStore{
		users: map[string]*User{
			"id1": {
				ID:                "id1",
				Username:          "test-user@" + hostname,
				Password:          "verysecure",
				FirstName:         "Test",
				LastName:          "User",
				Email:             "test-user@zitadel.ch",
				EmailVerified:     true,
				Phone:             "",
				PhoneVerified:     false,
				PreferredLanguage: language.German,
				IsAdmin:           true,
			},
			"id2": {
				ID:                "id2",
				Username:          "test-user2",
				Password:          "verysecure",
				FirstName:         "Test",
				LastName:          "User2",
				Email:             "test-user2@zitadel.ch",
				EmailVerified:     true,
				Phone:             "+12025550102",
				PhoneVerified:     true,
				PreferredLanguage: language.German,
				IsAdmin:           false,
				MiddleName:        "Example",
				Nickname:          "tester",
				Profile:           "https://example.com/test-user2",
				Picture:           "https://example.com/test-user2.png",
				Website:           "https://example.com",
				Gender:            "female",
				Birthdate:         "1990-01-31",
				Zoneinfo:          "Europe/Zurich",
				UpdatedAt:         time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC),
				Address: &oidc.UserInfoAddress{
					Formatted:     "Example Street 1\n9000 St. Gallen\nSwitzerland",
					StreetAddress: "Example Street 1",
					Locality:      "St. Gallen",
					Region:        "SG",
					PostalCode:    "9000",
					Country:       "Switzerland",
				},
			},
		},
	}
}

// ExampleClientID is only used in the example server
func (u userStore) ExampleClientID() string {
	return ServiceUserID
}

func (u userStore) GetUserByID(id string) *User {
	return u.users[id]
}

func (u userStore) GetUserByUsername(username string) *User {
	for _, user := range u.users {
		if user.Username == username {
			return user
		}
	}
	return nil
}
