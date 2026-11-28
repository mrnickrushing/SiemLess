"""AI copilot conversations, AI triage runs, daily AI token usage

Revision ID: 0021
Revises: 0019
Create Date: 2026-11-28

Numbered 0021 because the playbook workstream reserves 0020; if 0020 lands
first, re-point down_revision to '0020' when merging (both only add tables).
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

revision = '0021'
down_revision = '0019'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'ai_conversations',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('username', sa.String(255), nullable=False),
        sa.Column('title', sa.String(255), nullable=False, server_default='New conversation'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index('ix_ai_conversations_username', 'ai_conversations', ['username'])
    op.create_table(
        'ai_messages',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('conversation_id', UUID(as_uuid=True),
                  sa.ForeignKey('ai_conversations.id', ondelete='CASCADE'), nullable=False),
        sa.Column('role', sa.String(20), nullable=False),
        sa.Column('content', sa.Text(), nullable=False, server_default=''),
        sa.Column('mode', sa.String(20), nullable=True),
        sa.Column('context', sa.JSON(), nullable=True),
        sa.Column('tool_events', sa.JSON(), nullable=True),
        sa.Column('actions', sa.JSON(), nullable=True),
        sa.Column('citations', sa.JSON(), nullable=True),
        sa.Column('usage', sa.JSON(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index('ix_ai_messages_conversation_id', 'ai_messages', ['conversation_id'])
    op.create_table(
        'ai_triage_runs',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('alert_id', sa.String(36), nullable=False),
        sa.Column('trigger', sa.String(20), nullable=False),
        sa.Column('requested_by', sa.String(255), nullable=False),
        sa.Column('model', sa.String(100), nullable=False),
        sa.Column('served_model', sa.String(100), nullable=True),
        sa.Column('status', sa.String(30), nullable=False, server_default='queued'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('tool_calls', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('tool_log', sa.JSON(), nullable=True),
        sa.Column('input_tokens', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('output_tokens', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('cache_read_tokens', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('cost_usd', sa.Float(), nullable=False, server_default='0'),
        sa.Column('latency_ms', sa.Integer(), nullable=True),
        sa.Column('triage_report_id', sa.String(36), nullable=True),
        sa.Column('action_ids', sa.JSON(), nullable=True),
        sa.Column('error', sa.Text(), nullable=True),
    )
    op.create_index('ix_ai_triage_runs_alert_id', 'ai_triage_runs', ['alert_id'])
    op.create_index('ix_ai_triage_runs_status', 'ai_triage_runs', ['status'])
    op.create_table(
        'ai_usage_daily',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('day', sa.Date(), nullable=False),
        sa.Column('principal', sa.String(255), nullable=False),
        sa.Column('feature', sa.String(20), nullable=False),
        sa.Column('requests', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('input_tokens', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('output_tokens', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('cost_usd', sa.Float(), nullable=False, server_default='0'),
        sa.UniqueConstraint('day', 'principal', 'feature', name='uq_ai_usage_day_principal_feature'),
    )
    op.create_index('ix_ai_usage_daily_day', 'ai_usage_daily', ['day'])


def downgrade() -> None:
    op.drop_table('ai_usage_daily')
    op.drop_table('ai_triage_runs')
    op.drop_table('ai_messages')
    op.drop_table('ai_conversations')
