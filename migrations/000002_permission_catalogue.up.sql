-- Global permission catalogue (resource:action). Tenants compose their own
-- roles from these; the catalogue itself maps 1:1 to protected API actions.
INSERT INTO permissions (code, resource, action, description) VALUES
    ('tenant:read',       'tenant',     'read',   'View organization profile'),
    ('tenant:update',     'tenant',     'update', 'Change organization name'),
    ('user:create',       'user',       'create', 'Create users in the organization'),
    ('user:read',         'user',       'read',   'View users'),
    ('user:update',       'user',       'update', 'Edit users (name, status)'),
    ('user:delete',       'user',       'delete', 'Remove users from the organization'),
    ('role:create',       'role',       'create', 'Create roles'),
    ('role:read',         'role',       'read',   'View roles and the permission matrix'),
    ('role:update',       'role',       'update', 'Edit roles and their permissions'),
    ('role:delete',       'role',       'delete', 'Delete roles'),
    ('role:assign',       'role',       'assign', 'Assign and remove roles for users'),
    ('permission:read',   'permission', 'read',   'View the permission catalogue'),
    ('audit:read',        'audit',      'read',   'View audit logs')
ON CONFLICT (code) DO NOTHING;
