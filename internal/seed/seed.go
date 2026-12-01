// Package seed loads demo data so reviewers can try every flow immediately.
// It is idempotent: organizations or users that already exist are skipped.
package seed

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/config"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/database"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/platform/security"
	"github.com/sadhnasagar/multi-tenant-user-management-system/internal/store/dbgen"
)

// Example roles. These are DATA, not code: the application has no built-in
// roles except the protected Owner role created with each organization.
var exampleRoles = []struct {
	Name, Description string
	Permissions       []string
}{
	{"Admin", "Example role: insert, update, read and delete users",
		[]string{"user:create", "user:read", "user:update", "user:delete", "role:read", "permission:read",
			"invitation:create", "invitation:read", "invitation:delete", "session:read", "session:delete", "audit:read", "tenant:read"}},
	{"Manager", "Example role: insert, update and read users (no delete)",
		[]string{"user:create", "user:read", "user:update", "role:read", "invitation:create", "invitation:read", "tenant:read"}},
}

type demoUser struct {
	Email, Name string
	Roles       []string // role names in that tenant
}

type demoTenant struct {
	Name, Code string
	Users      []demoUser
}

var tenants = []demoTenant{
	{"NeoSoft Technologies", "neosofttech", []demoUser{
		{"owner@neosofttech.test", "Asha Owner", []string{"Owner"}},
		{"admin@neosofttech.test", "Arjun Admin", []string{"Admin"}},
		{"manager@neosofttech.test", "Meera Manager", []string{"Manager"}},
		{"ravi@example.test", "Ravi Multi-Tenant", []string{"Admin"}},
		{"staff1@neosofttech.test", "Sanjay Staff", nil},
		{"staff2@neosofttech.test", "Priya Staff", nil},
		{"staff3@neosofttech.test", "Kiran Staff", nil},
	}},
	{"Airtel", "airtel", []demoUser{
		{"owner@airtel.test", "Gita Owner", []string{"Owner"}},
		{"manager@airtel.test", "Gaurav Manager", []string{"Manager"}},
		{"ravi@example.test", "Ravi Multi-Tenant", []string{"Manager"}},
	}},
	{"InfoBeans", "infobeans", []demoUser{
		{"owner@infobeans.test", "Isha Owner", []string{"Owner"}},
		{"manager@infobeans.test", "Imran Manager", []string{"Manager"}},
	}},
	{"Wipro", "wipro", []demoUser{
		{"owner@wipro.test", "Waman Owner", []string{"Owner"}},
		{"manager@wipro.test", "Willa Manager", []string{"Manager"}},
	}},
	{"Tutree Technologies", "tutree", []demoUser{
		{"owner@tutree.test", "Tanvi Owner", []string{"Owner"}},
		{"manager@tutree.test", "Tarun Manager", []string{"Manager"}},
	}},
}

func Run(ctx context.Context, pool *pgxpool.Pool, cfg config.Config, log *slog.Logger) error {
	hasher := security.NewHasher(cfg.Auth.BcryptCost)
	demoHash, err := hasher.Hash(cfg.Seed.DemoPassword)
	if err != nil {
		return err
	}
	adminHash, err := hasher.Hash(cfg.Seed.PlatformAdminPassword)
	if err != nil {
		return err
	}
	txm := database.NewTxManager(pool)
	return txm.WithTx(ctx, func(q dbgen.Querier) error {
		if _, err := q.GetUserByEmail(ctx, cfg.Seed.PlatformAdminEmail); database.IsNoRows(err) {
			if _, err := q.CreateUser(ctx, dbgen.CreateUserParams{Email: cfg.Seed.PlatformAdminEmail, FullName: "Platform Admin",
				PasswordHash: adminHash, IsPlatformAdmin: true}); err != nil {
				return fmt.Errorf("create platform admin: %w", err)
			}
			log.Info("seeded platform admin", "email", cfg.Seed.PlatformAdminEmail)
		} else if err != nil {
			return err
		}

		users := map[string]uuid.UUID{}
		for _, t := range tenants {
			if _, err := q.GetTenantByCode(ctx, t.Code); err == nil {
				log.Info("tenant already seeded, skipping", "code", t.Code)
				continue
			} else if !database.IsNoRows(err) {
				return err
			}
			tn, err := q.CreateTenant(ctx, dbgen.CreateTenantParams{Name: t.Name, Code: t.Code})
			if err != nil {
				return fmt.Errorf("create tenant %s: %w", t.Code, err)
			}
			roles := map[string]uuid.UUID{}
			owner, err := q.CreateRole(ctx, dbgen.CreateRoleParams{TenantID: tn.ID, Name: "Owner",
				Description: "Full access. Protected: cannot be deleted or restricted.", IsOwner: true})
			if err != nil {
				return err
			}
			roles["Owner"] = owner.ID
			for _, er := range exampleRoles {
				r, err := q.CreateRole(ctx, dbgen.CreateRoleParams{TenantID: tn.ID, Name: er.Name, Description: er.Description})
				if err != nil {
					return err
				}
				if err := q.AddRolePermissions(ctx, dbgen.AddRolePermissionsParams{RoleID: r.ID, Codes: er.Permissions}); err != nil {
					return err
				}
				roles[er.Name] = r.ID
			}
			for _, u := range t.Users {
				id, ok := users[u.Email]
				if !ok {
					existing, err := q.GetUserByEmail(ctx, u.Email)
					switch {
					case err == nil:
						id = existing.ID
					case database.IsNoRows(err):
						created, err := q.CreateUser(ctx, dbgen.CreateUserParams{Email: u.Email, FullName: u.Name, PasswordHash: demoHash})
						if err != nil {
							return err
						}
						id = created.ID
					default:
						return err
					}
					users[u.Email] = id
				}
				if _, err := q.UpsertMembership(ctx, dbgen.UpsertMembershipParams{TenantID: tn.ID, UserID: id}); err != nil {
					return err
				}
				var roleIDs []uuid.UUID
				for _, rn := range u.Roles {
					roleIDs = append(roleIDs, roles[rn])
				}
				if len(roleIDs) > 0 {
					if err := q.AddUserRoles(ctx, dbgen.AddUserRolesParams{TenantID: tn.ID, UserID: id, RoleIds: roleIDs}); err != nil {
						return err
					}
				}
			}
			log.Info("seeded tenant", "code", t.Code, "users", len(t.Users))
		}
		return nil
	})
}
