# Copyright (c) 2026 Sumit Gupta
# All rights reserved.
#
# DB Migration Audit Toolkit
# Multi-database connection manager for database migration assessment.
#
# Unauthorized copying, modification, distribution, or use of this
# software, in whole or in part, is prohibited without prior written
# permission from the copyright holder.


"""
rowcount_audit.py

Source-to-target row count reconciliation module.

Features:
- Table row count comparison
- Missing table detection
- Record count variance
- Reconciliation percentage
- Migration status classification

Author: Sumit Gupta
Project: DB Migration Audit Toolkit
"""

from typing import Dict, List, Any, Optional
from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.sql import quoted_name


class RowCountAudit:
    """Compare table row counts between databases."""

    def __init__(
        self,
        source_engine: Engine,
        target_engine: Engine,
        source_schema: Optional[str] = None,
        target_schema: Optional[str] = None,
    ):
        self.source_engine = source_engine
        self.target_engine = target_engine
        self.source_schema = source_schema
        self.target_schema = target_schema

        self.results: List[Dict[str, Any]] = []

    @staticmethod
    def get_tables(
        engine: Engine,
        schema: Optional[str],
    ) -> set:
        """Retrieve table names."""

        return set(
            inspect(engine).get_table_names(schema=schema)
        )

    @staticmethod
    def count_rows(
        engine: Engine,
        table_name: str,
        schema: Optional[str],
    ) -> int:
        """
        Count records using safely quoted identifiers.

        Table and schema identifiers are quoted using
        the active database dialect.
        """

        preparer = engine.dialect.identifier_preparer

        table_identifier = preparer.quote(
            quoted_name(table_name, quote=True)
        )

        if schema:
            schema_identifier = preparer.quote(
                quoted_name(schema, quote=True)
            )

            full_table_name = (
                f"{schema_identifier}.{table_identifier}"
            )
        else:
            full_table_name = table_identifier

        query = text(
            f"SELECT COUNT(*) FROM {full_table_name}"
        )

        with engine.connect() as connection:
            result = connection.execute(query)

            return int(result.scalar_one())

    @staticmethod
    def calculate_variance(
        source_count: int,
        target_count: int,
    ) -> Dict[str, Any]:
        """Calculate row count variance."""

        difference = target_count - source_count

        if source_count == 0:
            percentage = (
                100.0 if target_count == 0 else 0.0
            )
        else:
            percentage = (
                min(target_count, source_count)
                / source_count
            ) * 100

        return {
            "difference": difference,
            "reconciliation_percentage": round(
                percentage, 2
            ),
        }

    def classify_status(
        self,
        source_count: int,
        target_count: int,
    ) -> str:
        """Classify migration reconciliation status."""

        if source_count == target_count:
            return "PASS"

        if target_count < source_count:
            return "CRITICAL"

        return "WARNING"

    def audit_table(
        self,
        table_name: str,
    ) -> Dict[str, Any]:
        """Compare a single table."""

        source_count = self.count_rows(
            self.source_engine,
            table_name,
            self.source_schema,
        )

        target_count = self.count_rows(
            self.target_engine,
            table_name,
            self.target_schema,
        )

        variance = self.calculate_variance(
            source_count,
            target_count,
        )

        result = {
            "table": table_name,
            "source_count": source_count,
            "target_count": target_count,
            "difference": variance["difference"],
            "reconciliation_percentage": (
                variance["reconciliation_percentage"]
            ),
            "status": self.classify_status(
                source_count,
                target_count,
            ),
        }

        self.results.append(result)

        return result

    def run_audit(
        self,
        selected_tables: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Execute row count reconciliation."""

        self.results = []

        source_tables = self.get_tables(
            self.source_engine,
            self.source_schema,
        )

        target_tables = self.get_tables(
            self.target_engine,
            self.target_schema,
        )

        if selected_tables is None:
            tables_to_audit = sorted(
                source_tables & target_tables
            )
        else:
            tables_to_audit = sorted(set(selected_tables))

        for table in tables_to_audit:

            if table not in source_tables:
                self.results.append({
                    "table": table,
                    "source_count": None,
                    "target_count": (
                        self.count_rows(
                            self.target_engine,
                            table,
                            self.target_schema,
                        )
                        if table in target_tables
                        else None
                    ),
                    "difference": None,
                    "reconciliation_percentage": None,
                    "status": "MISSING_IN_SOURCE",
                })
                continue

            if table not in target_tables:
                self.results.append({
                    "table": table,
                    "source_count": self.count_rows(
                        self.source_engine,
                        table,
                        self.source_schema,
                    ),
                    "target_count": None,
                    "difference": None,
                    "reconciliation_percentage": 0.0,
                    "status": "MISSING_IN_TARGET",
                })
                continue

            self.audit_table(table)

        return self.results

    def summary(self) -> Dict[str, Any]:
        """Generate reconciliation summary."""

        comparable = [
            result for result in self.results
            if result["source_count"] is not None
            and result["target_count"] is not None
        ]

        source_total = sum(
            result["source_count"]
            for result in comparable
        )

        target_total = sum(
            result["target_count"]
            for result in comparable
        )

        matched = sum(
            result["status"] == "PASS"
            for result in self.results
        )

        return {
            "total_tables": len(self.results),
            "matched_tables": matched,
            "failed_tables": sum(
                result["status"] == "CRITICAL"
                for result in self.results
            ),
            "warning_tables": sum(
                result["status"] == "WARNING"
                for result in self.results
            ),
            "source_total_rows": source_total,
            "target_total_rows": target_total,
            "total_row_difference": (
                target_total - source_total
            ),
        }


if __name__ == "__main__":

    print(
        "RowCountAudit module loaded. "
        "Initialize with source and target database engines."
    )
