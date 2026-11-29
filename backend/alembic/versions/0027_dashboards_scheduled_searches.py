"""Dashboards and scheduled searches.

Revision ID: 0027
Revises: 0026
Create Date: 2026-11-29
"""
import sqlalchemy as sa
from alembic import op

revision = '0027'
down_revision = '0026'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'dashboards',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('name', sa.String(120), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('owner', sa.String(255), nullable=False),
        sa.Column('shared', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('panels', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        'scheduled_searches',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('name', sa.String(120), nullable=False),
        sa.Column('query', sa.Text(), nullable=False),
        sa.Column('mode', sa.String(10), nullable=False, server_default='alert'),
        sa.Column('interval_minutes', sa.Integer(), nullable=False, server_default='60'),
        sa.Column('lookback', sa.String(10), nullable=False, server_default='-1h'),
        sa.Column('comparator', sa.String(3), nullable=False, server_default='gt'),
        sa.Column('threshold', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('severity', sa.String(10), nullable=False, server_default='medium'),
        sa.Column('mitre_technique', sa.String(20), nullable=True),
        sa.Column('recipients', sa.JSON(), nullable=True),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('owner', sa.String(255), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('last_run_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_result_rows', sa.Integer(), nullable=True),
        sa.Column('last_triggered_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_error', sa.Text(), nullable=True),
    )


def downgrade() -> None:
    op.drop_table('scheduled_searches')
    op.drop_table('dashboards')
