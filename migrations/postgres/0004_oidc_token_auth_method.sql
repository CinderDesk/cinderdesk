-- R05: Optional per-provider token endpoint authentication method
-- ('client_secret_basic', 'client_secret_post', 'none', or NULL for auto-negotiation).
ALTER TABLE oidc_providers ADD COLUMN token_endpoint_auth_method TEXT;
