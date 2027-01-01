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
schema_audit.py

Database schema comparison module for DB Migration Audit Toolkit.

Features:
- Source and target table comparison
- Missing table identification
- Missing column identification
- Datatype comparison
- Nullability comparison
- Default value comparison
- Structured audit results

Author: Sumit Gupta
"""

from typing import Dict, List, Any, Optional
from sqlalchemy import inspect
from sqlalchemy.engine import Engine


class SchemaAudit:
    """Compare database schemas between source and target."""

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
    def normalize_datatype(datatype: Any) -> str:
        """Normalize datatype representation for comparison."""
        return str(datatype).upper().replace(" ", "")

    @staticmethod
    def normalize_default(default: Any) -> Optional[str]:
        """Normalize default expressions for basic comparison."""
        if default is None:
            return None

        return str(default).strip().upper()

    def get_tables(self, engine: Engine, schema: Optional[str]) -> set:
        """Retrieve table names from a database."""
        inspector = inspect(engine)

        return set(
            inspector.get_table_names(schema=schema)
        )

    def get_columns(
        self,
        engine: Engine,
        table_name: str,
        schema: Optional[str],
    ) -> Dict[str, Dict[str, Any]]:
        """Retrieve column metadata for a table."""

        inspector = inspect(engine)

        columns = inspector.get_columns(
            table_name,
            schema=schema,
        )

        return {
            column["name"]: {
                "datatype": self.normalize_datatype(
                    column["type"]
                ),
                "nullable": column.get("nullable"),
                "default": self.normalize_default(
                    column.get("default")
                ),
                "primary_key": False,
            }
            for column in columns
        }

    def get_primary_keys(
        self,
        engine: Engine,
        table_name: str,
        schema: Optional[str],
    ) -> set:
        """Retrieve primary key column names."""

        inspector = inspect(engine)

        pk_info = inspector.get_pk_constraint(
            table_name,
            schema=schema,
        )

        return set(pk_info.get("constrained_columns") or [])

    def compare_tables(self) -> None:
        """Compare table existence between source and target."""

        source_tables = self.get_tables(
            self.source_engine,
            self.source_schema,
        )

        target_tables = self.get_tables(
            self.target_engine,
            self.target_schema,
        )

        for table in sorted(source_tables - target_tables):
            self.results.append({
                "object": table,
                "category": "TABLE",
                "issue": "TABLE_MISSING_IN_TARGET",
                "status": "CRITICAL",
                "details": "Source table does not exist in target."
            })

        for table in sorted(target_tables - source_tables):
            self.results.append({
                "object": table,
                "category": "TABLE",
                "issue": "EXTRA_TABLE_IN_TARGET",
                "status": "INFO",
                "details": "Table exists only in target database."
            })

        for table in sorted(source_tables & target_tables):
            self.results.append({
                "object": table,
                "category": "TABLE",
                "issue": "TABLE_EXISTS",
                "status": "PASS",
                "details": "Table exists in both databases."
            })

    def compare_columns(self, table_name: str) -> None:
        """Compare column metadata for a common table."""

        source_columns = self.get_columns(
            self.source_engine,
            table_name,
            self.source_schema,
        )

        target_columns = self.get_columns(
            self.target_engine,
            table_name,
            self.target_schema,
        )

        source_pk = self.get_primary_keys(
            self.source_engine,
            table_name,
            self.source_schema,
        )

        target_pk = self.get_primary_keys(
            self.target_engine,
            table_name,
            self.target_schema,
        )

        for column in sorted(source_columns.keys() - target_columns.keys()):
            self.results.append({
                "object": f"{table_name}.{column}",
                "category": "COLUMN",
                "issue": "COLUMN_MISSING_IN_TARGET",
                "status": "CRITICAL",
                "details": "Column exists in source but not target."
            })

        for column in sorted(target_columns.keys() - source_columns.keys()):
            self.results.append({
                "object": f"{table_name}.{column}",
                "category": "COLUMN",
                "issue": "EXTRA_COLUMN_IN_TARGET",
                "status": "WARNING",
                "details": "Column exists only in target."
            })

        for column in sorted(source_columns.keys() & target_columns.keys()):

            source = source_columns[column]
            target = target_columns[column]

            if source["datatype"] != target["datatype"]:
                self.results.append({
                    "object": f"{table_name}.{column}",
                    "category": "DATATYPE",
                    "issue": "DATATYPE_MISMATCH",
                    "status": "WARNING",
                    "details": (
                        f"Source: {source['datatype']}; "
                        f"Target: {target['datatype']}"
                    )
                })

            if source["nullable"] != target["nullable"]:
                self.results.append({
                    "object": f"{table_name}.{column}",
                    "category": "NULLABILITY",
                    "issue": "NULLABILITY_MISMATCH",
                    "status": "WARNING",
                    "details": (
                        f"Source: {source['nullable']}; "
                        f"Target: {target['nullable']}"
                    )
                })

            if source["default"] != target["default"]:
                self.results.append({
                    "object": f"{table_name}.{column}",
                    "category": "DEFAULT",
                    "issue": "DEFAULT_MISMATCH",
                    "status": "WARNING",
                    "details": (
                        f"Source: {source['default']}; "
                        f"Target: {target['default']}"
                    )
                })

            if (column in source_pk) != (column in target_pk):
                self.results.append({
                    "object": f"{table_name}.{column}",
                    "category": "PRIMARY_KEY",
                    "issue": "PRIMARY_KEY_MISMATCH",
                    "status": "CRITICAL",
                    "details": (
                        f"Source primary key: {column in source_pk}; "
                        f"Target primary key: {column in target_pk}"
                    )
                })

    def run_audit(self) -> List[Dict[str, Any]]:
        """Execute complete schema comparison."""

        self.results = []

        self.compare_tables()

        source_tables = self.get_tables(
            self.source_engine,
            self.source_schema,
        )

        target_tables = self.get_tables(
            self.target_engine,
            self.target_schema,
        )

        common_tables = source_tables & target_tables

        for table in sorted(common_tables):
            self.compare_columns(table)

        return self.results

    def summary(self) -> Dict[str, int]:
        """Generate audit summary by severity."""

        return {
            "total_checks": len(self.results),
            "passed": sum(
                r["status"] == "PASS" for r in self.results
            ),
            "warnings": sum(
                r["status"] == "WARNING" for r in self.results
            ),
            "critical": sum(
                r["status"] == "CRITICAL" for r in self.results
            ),
            "info": sum(
                r["status"] == "INFO" for r in self.results
            ),
        }


if __name__ == "__main__":
    print(
        "SchemaAudit module loaded. "
        "Initialize with source and target SQLAlchemy engines."
    )
