"""Create threat_indicators table

Revision ID: 0017
Revises: 0016
Create Date: 2026-06-01
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID, JSON

revision = '0017'
down_revision = '0016'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'threat_indicators',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('indicator_type', sa.String(30), nullable=False),
        sa.Column('value', sa.String(2048), nullable=False),
        sa.Column('confidence', sa.Integer(), nullable=False, server_default='50'),
        sa.Column('severity', sa.String(20), nullable=False, server_default='medium'),
        sa.Column('source', sa.String(50), nullable=False, server_default='manual'),
        sa.Column('tags', JSON, nullable=True),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('expiry', sa.DateTime(timezone=True), nullable=True),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('raw_data', JSON, nullable=True),
    )
    op.create_index('ix_threat_indicators_indicator_type', 'threat_indicators', ['indicator_type'])
    op.create_index('ix_threat_indicators_value', 'threat_indicators', ['value'])
    op.create_index('ix_threat_indicators_type_value', 'threat_indicators', ['indicator_type', 'value'], unique=True)


def downgrade() -> None:
    op.drop_index('ix_threat_indicators_type_value', table_name='threat_indicators')
    op.drop_index('ix_threat_indicators_value', table_name='threat_indicators')
    op.drop_index('ix_threat_indicators_indicator_type', table_name='threat_indicators')
    op.drop_table('threat_indicators')
