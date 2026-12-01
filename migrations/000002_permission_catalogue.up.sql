-- Global permission catalogue (resource:action). Tenants compose their own
-- roles from these; the catalogue itself maps 1:1 to protected API actions.
INSERT INTO permissions (code, resource, action, description) VALUES
    ('tenant:read',       'tenant',     'read',   'View organization profile, settings and statistics'),
    ('tenant:update',     'tenant',     'update', 'Change organization name and security settings'),
    ('user:create',       'user',       'create', 'Create users in the organization'),
    ('user:read',         'user',       'read',   'View and export users'),
    ('user:update',       'user',       'update', 'Edit users (name, status)'),
    ('user:delete',       'user',       'delete', 'Remove users from the organization'),
    ('role:create',       'role',       'create', 'Create and clone roles'),
    ('role:read',         'role',       'read',   'View roles and the permission matrix'),
    ('role:update',       'role',       'update', 'Edit roles and their permissions'),
    ('role:delete',       'role',       'delete', 'Delete roles'),
    ('role:assign',       'role',       'assign', 'Assign and remove roles for users'),
    ('permission:read',   'permission', 'read',   'View the permission catalogue'),
    ('invitation:create', 'invitation', 'create', 'Invite users and bulk-import users from CSV'),
    ('invitation:read',   'invitation', 'read',   'View invitations'),
    ('invitation:delete', 'invitation', 'delete', 'Revoke invitations'),
    ('session:read',      'session',    'read',   'View other users'' active sessions'),
    ('session:delete',    'session',    'delete', 'Force-logout other users'),
    ('apikey:create',     'apikey',     'create', 'Create API keys'),
    ('apikey:read',       'apikey',     'read',   'View API keys'),
    ('apikey:delete',     'apikey',     'delete', 'Revoke API keys'),
    ('audit:read',        'audit',      'read',   'View and export audit logs')
ON CONFLICT (code) DO NOTHING;
