package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"backend/internal/auth"
	"backend/internal/middleware"
	"backend/internal/platform/apperr"
	"backend/internal/platform/httpx"
	"backend/internal/rbac"
	"backend/internal/user"
)

// Roles serves /v1/admin/roles, /v1/admin/scopes and
// PUT /v1/admin/users/{id}/roles.
type Roles struct {
	svc      *rbac.Roles
	users    *user.Service
	maxBytes int64
}

// NewRoles returns the role management handler.
func NewRoles(svc *rbac.Roles, users *user.Service, maxBodyBytes int64) *Roles {
	return &Roles{svc: svc, users: users, maxBytes: maxBodyBytes}
}

// Routes registers the endpoints behind their policies.
func (h *Roles) Routes(r chi.Router, m auth.RouteMounter) {
	m.Mount(r, "listRoles", h.list)
	m.Mount(r, "createRole", h.create)
	m.Mount(r, "getRole", h.get)
	m.Mount(r, "updateRole", h.update)
	m.Mount(r, "deleteRole", h.delete)
	m.Mount(r, "replaceRoleScopes", h.replaceScopes)
	m.Mount(r, "listScopes", h.listScopes)
	m.Mount(r, "replaceUserRoles", h.replaceUserRoles)
}

// ---------------------------------------------------------------- DTOs

type roleResponse struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description *string   `json:"description"`
	IsSystem    bool      `json:"is_system"`
	Scopes      []string  `json:"scopes"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func toRole(r rbac.Role) roleResponse {
	scopes := r.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	return roleResponse{
		ID: r.ID.String(), Name: r.Name, Description: r.Description, IsSystem: r.IsSystem,
		Scopes: scopes, CreatedAt: r.CreatedAt.UTC(), UpdatedAt: r.UpdatedAt.UTC(),
	}
}

type createRoleRequest struct {
	Name        string   `json:"name"`
	Description *string  `json:"description"`
	Scopes      []string `json:"scopes"`
}

type updateRoleRequest struct {
	Name        *string         `json:"name"`
	Description json.RawMessage `json:"description"` // absent = keep, null = clear
}

type scopesRequest struct {
	Scopes *[]string `json:"scopes"`
}

type userRolesRequest struct {
	RoleIDs *[]uuid.UUID `json:"role_ids"`
}

type scopeResponse struct {
	Name        string  `json:"name"`
	Module      string  `json:"module"`
	Action      string  `json:"action"`
	Description *string `json:"description"`
}

// ---------------------------------------------------------------- handlers

func (h *Roles) list(w http.ResponseWriter, r *http.Request) {
	roles, err := h.svc.List(r.Context())
	if err != nil {
		writeRoleError(w, r, err)
		return
	}
	out := struct {
		Data []roleResponse `json:"data"`
	}{Data: make([]roleResponse, len(roles))}
	for i, x := range roles {
		out.Data[i] = toRole(x)
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (h *Roles) listScopes(w http.ResponseWriter, _ *http.Request) {
	reg := rbac.Registry()
	out := struct {
		Data []scopeResponse `json:"data"`
	}{Data: make([]scopeResponse, len(reg))}
	for i, s := range reg {
		d := s.Description
		out.Data[i] = scopeResponse{Name: string(s.Name), Module: s.Module, Action: s.Action, Description: &d}
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (h *Roles) get(w http.ResponseWriter, r *http.Request) {
	id, ok := roleID(w, r)
	if !ok {
		return
	}
	role, err := h.svc.Get(r.Context(), id)
	if err != nil {
		writeRoleError(w, r, err)
		return
	}
	writeRole(w, http.StatusOK, role)
}

func (h *Roles) create(w http.ResponseWriter, r *http.Request) {
	var req createRoleRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	role, err := h.svc.Create(r.Context(), principal(r).UserID,
		rbac.CreateRoleInput{Name: req.Name, Description: req.Description, Scopes: req.Scopes})
	if err != nil {
		writeRoleError(w, r, err)
		return
	}
	w.Header().Set("Location", "/v1/admin/roles/"+role.ID.String())
	writeRole(w, http.StatusCreated, role)
}

func (h *Roles) update(w http.ResponseWriter, r *http.Request) {
	id, ok := roleID(w, r)
	if !ok {
		return
	}
	expected, ok := singleVersion(w, r)
	if !ok {
		return
	}
	var req updateRoleRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	in := rbac.UpdateRoleInput{Name: req.Name}
	if req.Description != nil {
		in.DescriptionSet = true
		if string(req.Description) != "null" {
			var d string
			if err := json.Unmarshal(req.Description, &d); err != nil {
				httpx.WriteError(w, r, apperr.Invalid("/description", apperr.CodeInvalidFormat, "description must be a string or null"))
				return
			}
			in.Description = &d
		}
	}
	role, err := h.svc.Update(r.Context(), principal(r).UserID, id, expected, in)
	if err != nil {
		writeRoleError(w, r, err)
		return
	}
	writeRole(w, http.StatusOK, role)
}

func (h *Roles) delete(w http.ResponseWriter, r *http.Request) {
	id, ok := roleID(w, r)
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), principal(r).UserID, id); err != nil {
		writeRoleError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Roles) replaceScopes(w http.ResponseWriter, r *http.Request) {
	id, ok := roleID(w, r)
	if !ok {
		return
	}
	expected, ok := singleVersion(w, r)
	if !ok {
		return
	}
	var req scopesRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if req.Scopes == nil {
		httpx.WriteError(w, r, apperr.Invalid("/scopes", apperr.CodeRequired, "scopes is required"))
		return
	}
	role, err := h.svc.ReplaceScopes(r.Context(), principal(r).UserID, id, expected, *req.Scopes)
	if err != nil {
		writeRoleError(w, r, err)
		return
	}
	writeRole(w, http.StatusOK, role)
}

func (h *Roles) replaceUserRoles(w http.ResponseWriter, r *http.Request) {
	id, ok := userID(w, r)
	if !ok {
		return
	}
	expected, ok := singleVersion(w, r)
	if !ok {
		return
	}
	var req userRolesRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if req.RoleIDs == nil {
		httpx.WriteError(w, r, apperr.Invalid("/role_ids", apperr.CodeRequired, "role_ids is required"))
		return
	}
	if err := h.svc.ReplaceUserRoles(r.Context(), principal(r).UserID, id, expected, *req.RoleIDs); err != nil {
		writeRoleError(w, r, err)
		return
	}
	u, err := h.users.GetWithRoles(r.Context(), id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeUser(w, u)
}

// ---------------------------------------------------------------- helpers

func roleID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "roleId"))
	if err != nil {
		writeRoleError(w, r, rbac.ErrRoleNotFound)
		return uuid.Nil, false
	}
	return id, true
}

// singleVersion reads If-Match for endpoints that compare one version
// under the row lock: the first strong "vN" tag is used; none is a 412.
func singleVersion(w http.ResponseWriter, r *http.Request) (int64, bool) {
	versions, err := httpx.IfMatchVersions(r)
	if err != nil {
		httpx.WritePreconditionRequired(w, r)
		return 0, false
	}
	if len(versions) == 0 {
		return 0, true // matches no row version: the service reports the conflict
	}
	return versions[0], true
}

func writeRole(w http.ResponseWriter, status int, role rbac.Role) {
	w.Header().Set("ETag", httpx.ETag(role.RowVersion))
	httpx.WriteJSON(w, status, toRole(role))
}

func writeRoleError(w http.ResponseWriter, r *http.Request, err error) {
	var unknown *rbac.UnknownScopeError
	switch {
	case errors.As(err, &unknown):
		httpx.WriteProblem(w, r, http.StatusBadRequest, httpx.CodeUnknownScope, "Unknown scope", "")
	case errors.Is(err, rbac.ErrRoleNotFound):
		httpx.WriteProblem(w, r, http.StatusNotFound, httpx.CodeRoleNotFound, "Role not found", "")
	case errors.Is(err, rbac.ErrUserNotFound):
		httpx.WriteProblem(w, r, http.StatusNotFound, httpx.CodeUserNotFound, "User not found", "")
	case errors.Is(err, rbac.ErrRoleNameTaken):
		httpx.WriteProblem(w, r, http.StatusConflict, httpx.CodeRoleNameTaken, "Role name already in use", "")
	case errors.Is(err, rbac.ErrRoleInUse):
		httpx.WriteProblem(w, r, http.StatusConflict, httpx.CodeRoleInUse, "Role is still assigned", "remove it from every user first")
	case errors.Is(err, rbac.ErrRoleVersionConflict):
		httpx.WriteProblem(w, r, http.StatusPreconditionFailed, httpx.CodeRoleVersionConflict,
			"The role was changed by someone else", "read the role again and retry with its current ETag")
	case errors.Is(err, rbac.ErrUserVersionConflict):
		httpx.WriteProblem(w, r, http.StatusPreconditionFailed, httpx.CodeUserVersionConflict,
			"The user was changed by someone else", "read the user again and retry with its current ETag")
	case errors.Is(err, rbac.ErrSystemRoleProtected):
		httpx.WriteProblem(w, r, http.StatusForbidden, httpx.CodeSystemRoleProtected, "System roles cannot be changed this way", "")
	case errors.Is(err, rbac.ErrRoleNotDelegable):
		httpx.WriteProblem(w, r, http.StatusForbidden, httpx.CodeRoleNotDelegable, "You may not grant or revoke this role", "")
	case errors.Is(err, rbac.ErrSelfEscalation):
		httpx.WriteProblem(w, r, http.StatusForbidden, httpx.CodeSelfEscalation, "You may not change your own privileges", "")
	case errors.Is(err, rbac.ErrMFARequiredForRole):
		httpx.WriteProblem(w, r, http.StatusConflict, httpx.CodeMFARequiredForRole,
			"Every holder of a privileged role must have MFA enabled", "")
	case errors.Is(err, rbac.ErrLastSuperAdmin):
		httpx.WriteProblem(w, r, http.StatusConflict, httpx.CodeLastSuperAdmin,
			"The last active super administrator cannot be removed", "")
	case errors.Is(err, rbac.ErrInsufficientScope), errors.Is(err, rbac.ErrSubjectInactive),
		errors.Is(err, rbac.ErrResourceForbidden), errors.Is(err, rbac.ErrMFARequired):
		middleware.WriteAuthzError(w, r, err)
	default:
		httpx.WriteError(w, r, err)
	}
}
