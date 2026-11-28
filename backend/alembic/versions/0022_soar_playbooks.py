"""SOAR: playbook-as-code provenance, dry-run/live mode, resumable runs and
human approval gates.

Revision ID: 0022
Revises: 0021
Create Date: 2026-11-28
"""
from alembic import op
import sqlalchemy as sa

revision = '0022'
down_revision = '0021'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('playbooks', sa.Column('playbook_uid', sa.String(100), nullable=True))
    op.add_column('playbooks', sa.Column('source', sa.String(20), nullable=False, server_default='custom'))
    # Existing playbooks were already running live; keep that, but new ones default to dry_run.
    op.add_column('playbooks', sa.Column('mode', sa.String(10), nullable=False, server_default='live'))
    op.alter_column('playbooks', 'mode', server_default='dry_run')
    op.add_column('playbooks', sa.Column('meta', sa.JSON(), nullable=True))
    op.add_column('playbooks', sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('playbooks', sa.Column('updated_by', sa.String(255), nullable=True))
    op.create_unique_constraint('uq_playbooks_playbook_uid', 'playbooks', ['playbook_uid'])

    op.add_column('playbook_runs', sa.Column('mode', sa.String(10), nullable=False, server_default='live'))
    op.add_column('playbook_runs', sa.Column('playbook_name', sa.String(255), nullable=True))
    op.add_column('playbook_runs', sa.Column('playbook_snapshot', sa.JSON(), nullable=True))
    op.add_column('playbook_runs', sa.Column('state', sa.JSON(), nullable=True))
    op.add_column('playbook_runs', sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True))
    op.create_index('ix_playbook_runs_alert_id', 'playbook_runs', ['alert_id'])
    op.create_index('ix_playbook_runs_started_at', 'playbook_runs', ['started_at'])

    op.create_table(
        'playbook_approvals',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('run_id', sa.String(36), nullable=False),
        sa.Column('playbook_id', sa.String(36), nullable=False),
        sa.Column('playbook_name', sa.String(255), nullable=True),
        sa.Column('step_id', sa.String(64), nullable=False),
        sa.Column('alert_id', sa.String(36), nullable=True),
        sa.Column('mode', sa.String(10), nullable=False, server_default='live'),
        sa.Column('title', sa.String(500), nullable=False),
        sa.Column('summary', sa.Text(), nullable=True),
        sa.Column('plan', sa.JSON(), nullable=True),
        sa.Column('status', sa.String(20), nullable=False, server_default='pending'),
        sa.Column('requested_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('decided_by', sa.String(255), nullable=True),
        sa.Column('decided_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('decision_note', sa.Text(), nullable=True),
    )
    op.create_index('ix_playbook_approvals_run_id', 'playbook_approvals', ['run_id'])
    op.create_index('ix_playbook_approvals_status', 'playbook_approvals', ['status'])


def downgrade() -> None:
    op.drop_table('playbook_approvals')
    op.drop_index('ix_playbook_runs_started_at', table_name='playbook_runs')
    op.drop_index('ix_playbook_runs_alert_id', table_name='playbook_runs')
    for col in ('updated_at', 'state', 'playbook_snapshot', 'playbook_name', 'mode'):
        op.drop_column('playbook_runs', col)
    op.drop_constraint('uq_playbooks_playbook_uid', 'playbooks', type_='unique')
    for col in ('updated_by', 'updated_at', 'meta', 'mode', 'source', 'playbook_uid'):
        op.drop_column('playbooks', col)
