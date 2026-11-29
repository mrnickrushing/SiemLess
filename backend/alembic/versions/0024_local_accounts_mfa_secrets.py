"""Local accounts (bcrypt), TOTP MFA, SCIM fields, secrets encrypted at rest, audit log.

* org_users: password_hash, active, display_name, external_id (SCIM), mfa_*,
  last_login_at, updated_at.
* Credentials already stored in integration_configs.config,
  cloud_connectors.config, threat_feed_connectors.api_key and
  sso_configs.client_secret are encrypted in place (Fernet, key derived from
  SECRET_KEY: see app/services/secrets_box.py). Columns that hold an encrypted
  token become TEXT.
* audit_log: one row per state-changing API request by a human or token.

Revision ID: 0024
Revises: 0023
Create Date: 2026-11-29
"""
import json

import sqlalchemy as sa
from alembic import op

revision = '0024'
down_revision = '0023'
branch_labels = None
depends_on = None


def _encrypt_existing(bind) -> None:
    from app.services.secrets_box import encrypt_config, encrypt_str, is_encrypted

    for table in ("integration_configs", "cloud_connectors"):
        rows = bind.execute(sa.text(f"SELECT id, config FROM {table}")).fetchall()
        for rid, config in rows:
            if config is None:
                continue
            cfg = json.loads(config) if isinstance(config, str) else config
            enc = encrypt_config(cfg)
            if enc != cfg:
                bind.execute(sa.text(f"UPDATE {table} SET config = :c WHERE id = :i"),
                             {"c": json.dumps(enc), "i": rid})
    for table, col in (("threat_feed_connectors", "api_key"), ("sso_configs", "client_secret")):
        rows = bind.execute(sa.text(f"SELECT id, {col} FROM {table}")).fetchall()
        for rid, value in rows:
            if value and not is_encrypted(value):
                bind.execute(sa.text(f"UPDATE {table} SET {col} = :v WHERE id = :i"),
                             {"v": encrypt_str(value), "i": rid})


def upgrade() -> None:
    op.add_column('org_users', sa.Column('password_hash', sa.String(255), nullable=True))
    op.add_column('org_users', sa.Column('active', sa.Boolean(), nullable=False, server_default=sa.true()))
    op.add_column('org_users', sa.Column('display_name', sa.String(255), nullable=True))
    op.add_column('org_users', sa.Column('external_id', sa.String(255), nullable=True))
    op.create_index('ix_org_users_external_id', 'org_users', ['external_id'])
    op.add_column('org_users', sa.Column('mfa_secret', sa.Text(), nullable=True))
    op.add_column('org_users', sa.Column('mfa_enabled', sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column('org_users', sa.Column('mfa_last_step', sa.BigInteger(), nullable=True))
    op.add_column('org_users', sa.Column('mfa_recovery_hashes', sa.JSON(), nullable=True))
    op.add_column('org_users', sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('org_users', sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('org_users', sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=True))

    op.alter_column('threat_feed_connectors', 'api_key', type_=sa.Text(), existing_nullable=True)
    op.alter_column('sso_configs', 'client_secret', type_=sa.Text(), existing_nullable=False)

    op.create_table(
        'audit_log',
        sa.Column('id', sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column('at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('actor', sa.String(255), nullable=False),
        sa.Column('scope', sa.String(20), nullable=False, server_default='full'),
        sa.Column('token_id', sa.String(36), nullable=True),
        sa.Column('method', sa.String(10), nullable=False),
        sa.Column('path', sa.String(500), nullable=False),
        sa.Column('status', sa.Integer(), nullable=False),
        sa.Column('ip', sa.String(64), nullable=True),
        sa.Column('user_agent', sa.String(300), nullable=True),
        sa.Column('duration_ms', sa.Float(), nullable=True),
    )
    op.create_index('ix_audit_log_at', 'audit_log', ['at'])
    op.create_index('ix_audit_log_actor_at', 'audit_log', ['actor', 'at'])

    _encrypt_existing(op.get_bind())


def downgrade() -> None:
    from app.services.secrets_box import decrypt_config, decrypt_str

    bind = op.get_bind()
    for table in ("integration_configs", "cloud_connectors"):
        for rid, config in bind.execute(sa.text(f"SELECT id, config FROM {table}")).fetchall():
            if config is not None:
                cfg = json.loads(config) if isinstance(config, str) else config
                bind.execute(sa.text(f"UPDATE {table} SET config = :c WHERE id = :i"),
                             {"c": json.dumps(decrypt_config(cfg)), "i": rid})
    for table, col in (("threat_feed_connectors", "api_key"), ("sso_configs", "client_secret")):
        for rid, value in bind.execute(sa.text(f"SELECT id, {col} FROM {table}")).fetchall():
            if value:
                bind.execute(sa.text(f"UPDATE {table} SET {col} = :v WHERE id = :i"),
                             {"v": decrypt_str(value), "i": rid})
    op.drop_index('ix_audit_log_actor_at', table_name='audit_log')
    op.drop_index('ix_audit_log_at', table_name='audit_log')
    op.drop_table('audit_log')
    op.alter_column('sso_configs', 'client_secret', type_=sa.String(500), existing_nullable=False)
    op.alter_column('threat_feed_connectors', 'api_key', type_=sa.String(500), existing_nullable=True)
    for col in ('deleted_at', 'updated_at', 'last_login_at', 'mfa_recovery_hashes', 'mfa_last_step', 'mfa_enabled',
                'mfa_secret', 'external_id', 'display_name', 'active', 'password_hash'):
        if col == 'external_id':
            op.drop_index('ix_org_users_external_id', table_name='org_users')
        op.drop_column('org_users', col)
