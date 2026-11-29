"""Content packs: installed packs, and which pack a rule / playbook came from.

Revision ID: 0025
Revises: 0024
Create Date: 2026-11-29
"""
import sqlalchemy as sa
from alembic import op

revision = '0025'
down_revision = '0024'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'content_packs',
        sa.Column('id', sa.String(60), primary_key=True),
        sa.Column('name', sa.String(120), nullable=False),
        sa.Column('version', sa.String(20), nullable=False),
        sa.Column('source', sa.String(20), nullable=False),
        sa.Column('files', sa.JSON(), nullable=False),
        sa.Column('digest', sa.String(64), nullable=False),
        sa.Column('signed_by', sa.String(32), nullable=True),
        sa.Column('test_report', sa.JSON(), nullable=True),
        sa.Column('installed_by', sa.String(255), nullable=False),
        sa.Column('installed_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.add_column('correlation_rules', sa.Column('pack_id', sa.String(60), nullable=True))
    op.create_index('ix_correlation_rules_pack_id', 'correlation_rules', ['pack_id'])
    op.add_column('playbooks', sa.Column('pack_id', sa.String(60), nullable=True))
    op.create_index('ix_playbooks_pack_id', 'playbooks', ['pack_id'])


def downgrade() -> None:
    op.drop_index('ix_playbooks_pack_id', table_name='playbooks')
    op.drop_column('playbooks', 'pack_id')
    op.drop_index('ix_correlation_rules_pack_id', table_name='correlation_rules')
    op.drop_column('correlation_rules', 'pack_id')
    op.drop_table('content_packs')
