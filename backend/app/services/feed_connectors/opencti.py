"""OpenCTI threat intelligence feed connector via GraphQL."""
import logging
from datetime import datetime
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.services.feed_connectors.base import BaseFeedConnector, upsert_indicators

logger = logging.getLogger(__name__)

_OPENCTI_TO_INDICATOR_TYPE = {
    "IPv4-Addr": "ip",
    "IPv6-Addr": "ip",
    "Domain-Name": "domain",
    "Url": "url",
    "StixFile": "hash_sha256",
    "Email-Addr": "email",
}

_GQL_QUERY = """
query GetIndicators($first: Int, $after: String) {
  indicators(first: $first, after: $after) {
    pageInfo { hasNextPage endCursor }
    edges {
      node {
        id
        name
        pattern_type
        indicator_types
        valid_from
        confidence
        observables {
          edges {
            node {
              entity_type
              ... on IPv4Addr { value }
              ... on DomainName { value }
              ... on Url { value }
            }
          }
        }
      }
    }
  }
}
"""


class OpenCTIFeedConnector(BaseFeedConnector):

    async def pull(self, db: AsyncSession, since: Optional[datetime] = None) -> int:
        """
        Fetches indicators from an OpenCTI GraphQL endpoint and inserts any new indicators into the database.
        
        Parameters:
            db (AsyncSession): Database session used to query existing indicators and add new ThreatIndicator records.
            since (Optional[datetime]): Accepted for compatibility but not used by this implementation.
        
        Returns:
            int: The number of ThreatIndicator records inserted into the database.
        
        Raises:
            Exception: Propagates exceptions from the HTTP request or response processing when the GraphQL query fails.
        """
        try:
            async with self.http() as client:
                resp = await client.post(
                    f"{self.url.rstrip('/')}/graphql",
                    headers={
                        "Authorization": f"Bearer {self.api_key or ''}",
                        "Content-Type": "application/json",
                    },
                    json={"query": _GQL_QUERY, "variables": {"first": 500}},
                )
                resp.raise_for_status()
        except Exception as exc:
            logger.error("OpenCTI GraphQL query failed: %s", exc)
            raise

        data = resp.json().get("data", {})
        items = []
        for edge in data.get("indicators", {}).get("edges", []):
            node = edge.get("node", {})
            for obs_edge in node.get("observables", {}).get("edges", []):
                obs = obs_edge.get("node", {})
                indicator_type = _OPENCTI_TO_INDICATOR_TYPE.get(obs.get("entity_type", ""))
                if indicator_type and obs.get("value"):
                    items.append({"indicator_type": indicator_type, "value": obs["value"],
                                  "confidence": int(node.get("confidence") or 50),
                                  "tags": ["opencti"] + (node.get("indicator_types") or []),
                                  "description": node.get("name", "")})
        self.new_indicators = await upsert_indicators(db, items, "opencti")
        return len(self.new_indicators)
