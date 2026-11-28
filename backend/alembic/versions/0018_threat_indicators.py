"""Create threat_indicators table

Revision ID: 0018
Revises: 0017
Create Date: 2026-06-01

This file was originally committed as a second revision "0017", which gave
Alembic two heads with the same id. It is now 0018. Because a database may
already have been stamped "0017" after applying *either* of the two files,
this revision is idempotent: it creates threat_indicators only if missing,
and re-runs the network scanner migration if those tables are missing.
"""
import importlib.util
import os

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID, JSON

revision = '0018'
down_revision = '0017'
branch_labels = None
depends_on = None


def _ensure_network_scanner_tables() -> None:
    inspector = sa.inspect(op.get_bind())
    if inspector.has_table('network_scans'):
        return
    path = os.path.join(os.path.dirname(__file__), '0017_network_scanner.py')
    spec = importlib.util.spec_from_file_location('_mig_0017_network_scanner', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    module.upgrade()


def upgrade() -> None:
    _ensure_network_scanner_tables()
    if sa.inspect(op.get_bind()).has_table('threat_indicators'):
        return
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
