"""Endpoint agents and their command queue.

Revision ID: 0026
Revises: 0025
Create Date: 2026-11-29
"""
import sqlalchemy as sa
from alembic import op

revision = '0026'
down_revision = '0025'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'endpoints',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('hostname', sa.String(255), nullable=False),
        sa.Column('os', sa.String(40), nullable=False),
        sa.Column('os_version', sa.String(200), nullable=True),
        sa.Column('arch', sa.String(20), nullable=True),
        sa.Column('agent_version', sa.String(40), nullable=True),
        sa.Column('ip_addresses', sa.JSON(), nullable=True),
        sa.Column('token_id', sa.String(36), nullable=True),
        sa.Column('enrolled_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=True),
        sa.Column('isolated', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('atomic_enabled', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('capabilities', sa.JSON(), nullable=True),
        sa.Column('status_detail', sa.JSON(), nullable=True),
        sa.Column('tags', sa.JSON(), nullable=True),
        sa.Column('revoked', sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_index('ix_endpoints_hostname', 'endpoints', ['hostname'])
    op.create_table(
        'endpoint_commands',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('endpoint_id', sa.String(36), sa.ForeignKey('endpoints.id', ondelete='CASCADE'), nullable=False),
        sa.Column('kind', sa.String(30), nullable=False),
        sa.Column('params', sa.JSON(), nullable=True),
        sa.Column('status', sa.String(20), nullable=False, server_default='pending'),
        sa.Column('requested_by', sa.String(255), nullable=False),
        sa.Column('reason', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('sent_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('result', sa.JSON(), nullable=True),
    )
    op.create_index('ix_endpoint_commands_endpoint_id', 'endpoint_commands', ['endpoint_id'])
    op.create_table(
        'purple_runs',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('endpoint_id', sa.String(36), sa.ForeignKey('endpoints.id', ondelete='CASCADE'), nullable=False),
        sa.Column('hostname', sa.String(255), nullable=False),
        sa.Column('test_id', sa.String(80), nullable=False),
        sa.Column('technique', sa.String(20), nullable=False),
        sa.Column('expected_rules', sa.JSON(), nullable=False),
        sa.Column('command_id', sa.String(36), nullable=True),
        sa.Column('status', sa.String(20), nullable=False, server_default='queued'),
        sa.Column('requested_by', sa.String(255), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('executed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('resolved_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('alert_ids', sa.JSON(), nullable=True),
        sa.Column('details', sa.JSON(), nullable=True),
    )
    op.create_index('ix_purple_runs_endpoint_id', 'purple_runs', ['endpoint_id'])
    op.create_index('ix_purple_runs_technique', 'purple_runs', ['technique'])


def downgrade() -> None:
    op.drop_index('ix_purple_runs_technique', table_name='purple_runs')
    op.drop_index('ix_purple_runs_endpoint_id', table_name='purple_runs')
    op.drop_table('purple_runs')
    op.drop_index('ix_endpoint_commands_endpoint_id', table_name='endpoint_commands')
    op.drop_table('endpoint_commands')
    op.drop_index('ix_endpoints_hostname', table_name='endpoints')
    op.drop_table('endpoints')
