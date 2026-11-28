"""Detection engineering: rule provenance, ATT&CK lists, suppressions,
triage metrics, scoped API tokens and AI-agent guardrail tables.

Revision ID: 0019
Revises: 0018
Create Date: 2026-11-28
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

revision = '0019'
down_revision = '0018'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- correlation_rules -------------------------------------------------
    op.add_column('correlation_rules', sa.Column('mitre_techniques', sa.JSON(), nullable=True))
    op.add_column('correlation_rules', sa.Column('rule_uid', sa.String(100), nullable=True))
    op.add_column(
        'correlation_rules',
        sa.Column('source', sa.String(20), nullable=False, server_default='custom'),
    )
    op.add_column('correlation_rules', sa.Column('source_document', sa.Text(), nullable=True))
    op.add_column(
        'correlation_rules',
        sa.Column('suppressed_count', sa.Integer(), nullable=False, server_default='0'),
    )
    op.create_unique_constraint('uq_correlation_rules_rule_uid', 'correlation_rules', ['rule_uid'])

    # --- alerts ------------------------------------------------------------
    op.add_column('alerts', sa.Column('triaged_at', sa.DateTime(timezone=True), nullable=True))
    # Backfill: anything already past "open" was triaged no later than it was resolved.
    op.execute(
        "UPDATE alerts SET triaged_at = resolved_at "
        "WHERE triaged_at IS NULL AND resolved_at IS NOT NULL"
    )

    # --- api_tokens ----------------------------------------------------------
    op.add_column(
        'api_tokens',
        sa.Column('scope', sa.String(20), nullable=False, server_default='full'),
    )

    # --- rule_suppressions --------------------------------------------------
    op.create_table(
        'rule_suppressions',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column(
            'rule_id', UUID(as_uuid=True),
            sa.ForeignKey('correlation_rules.id', ondelete='CASCADE'), nullable=True,
        ),
        sa.Column('name', sa.String(255), nullable=False),
        sa.Column('field', sa.String(255), nullable=True),
        sa.Column('op', sa.String(20), nullable=False, server_default='equals'),
        sa.Column('value', sa.JSON(), nullable=True),
        sa.Column('condition', sa.JSON(), nullable=True),
        sa.Column('reason', sa.Text(), nullable=True),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('hit_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('last_hit_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_by', sa.String(255), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index('ix_rule_suppressions_rule_id', 'rule_suppressions', ['rule_id'])

    # --- agent tables --------------------------------------------------------
    op.create_table(
        'agent_audit_log',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('agent', sa.String(255), nullable=False),
        sa.Column('token_id', sa.String(36), nullable=True),
        sa.Column('tool', sa.String(100), nullable=True),
        sa.Column('session_id', sa.String(100), nullable=True),
        sa.Column('method', sa.String(10), nullable=False),
        sa.Column('path', sa.String(500), nullable=False),
        sa.Column('query', sa.Text(), nullable=True),
        sa.Column('status_code', sa.Integer(), nullable=False),
        sa.Column('allowed', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('duration_ms', sa.Float(), nullable=True),
        sa.Column('client_ip', sa.String(45), nullable=True),
    )
    op.create_index('ix_agent_audit_log_created_at', 'agent_audit_log', ['created_at'])
    op.create_index('ix_agent_audit_log_agent', 'agent_audit_log', ['agent'])

    op.create_table(
        'agent_triage_reports',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('alert_id', sa.String(36), nullable=False),
        sa.Column('agent', sa.String(255), nullable=False),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('verdict', sa.String(30), nullable=False),
        sa.Column('confidence', sa.Float(), nullable=False, server_default='0.5'),
        sa.Column('evidence', sa.JSON(), nullable=False),
        sa.Column('recommended_actions', sa.JSON(), nullable=True),
        sa.Column('status', sa.String(20), nullable=False, server_default='draft'),
        sa.Column('reviewed_by', sa.String(255), nullable=True),
        sa.Column('reviewed_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index('ix_agent_triage_reports_alert_id', 'agent_triage_reports', ['alert_id'])

    op.create_table(
        'agent_actions',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('action', sa.String(50), nullable=False),
        sa.Column('target', sa.String(500), nullable=False),
        sa.Column('alert_id', sa.String(36), nullable=True),
        sa.Column('justification', sa.Text(), nullable=False),
        sa.Column('evidence', sa.JSON(), nullable=False),
        sa.Column('requested_by', sa.String(255), nullable=False),
        sa.Column('status', sa.String(30), nullable=False, server_default='pending_approval'),
        sa.Column('decided_by', sa.String(255), nullable=True),
        sa.Column('decided_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('decision_note', sa.Text(), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('result', sa.JSON(), nullable=True),
    )
    op.create_index('ix_agent_actions_created_at', 'agent_actions', ['created_at'])
    op.create_index('ix_agent_actions_status', 'agent_actions', ['status'])
    op.create_index('ix_agent_actions_alert_id', 'agent_actions', ['alert_id'])


def downgrade() -> None:
    op.drop_table('agent_actions')
    op.drop_table('agent_triage_reports')
    op.drop_table('agent_audit_log')
    op.drop_table('rule_suppressions')
    op.drop_column('api_tokens', 'scope')
    op.drop_column('alerts', 'triaged_at')
    op.drop_constraint('uq_correlation_rules_rule_uid', 'correlation_rules', type_='unique')
    for col in ('suppressed_count', 'source_document', 'source', 'rule_uid', 'mitre_techniques'):
        op.drop_column('correlation_rules', col)
