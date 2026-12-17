package op_test

import (
	"context"
	"errors"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"github.com/zitadel/oidc/v3/pkg/op/mock"
)

func TestRefreshTokenRequestByRefreshToken(t *testing.T) {
	tests := []struct {
		name       string
		storageErr error
		want       *oidc.Error
	}{
		{
			name:       "plain storage error is invalid_grant",
			storageErr: errors.New("token not found"),
			want:       oidc.ErrInvalidGrant(),
		},
		{
			name:       "OAuth error from storage is kept",
			storageErr: oidc.ErrServerError().WithParent(errors.New("database down")),
			want:       oidc.ErrServerError(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			storage := mock.NewMockStorage(gomock.NewController(t))
			storage.EXPECT().TokenRequestByRefreshToken(gomock.Any(), "token").Return(nil, tt.storageErr)

			_, err := op.RefreshTokenRequestByRefreshToken(context.Background(), storage, "token")
			require.Error(t, err)
			// The error type that RequestError and the Server write to the client.
			assert.Equal(t, tt.want.ErrorType, oidc.DefaultToServerError(err, err.Error()).ErrorType)
			assert.ErrorIs(t, err, tt.storageErr)
		})
	}
}
