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
datatype_audit.py

Datatype compatibility assessment for heterogeneous
database migration.

Supported platforms:
Oracle, PostgreSQL, MySQL, Microsoft SQL Server.

Author: Sumit Gupta
Project: DB Migration Audit Toolkit
"""

from typing import Dict, List, Any, Optional


class DataTypeAudit:
    """Analyze datatype compatibility between databases."""

    TYPE_MAPPING = {
        "NUMBER": "NUMERIC",
        "INTEGER": "INTEGER",
        "INT": "INTEGER",
        "FLOAT": "FLOAT",
        "BINARY_FLOAT": "REAL",
        "BINARY_DOUBLE": "DOUBLE PRECISION",
        "VARCHAR2": "VARCHAR",
        "NVARCHAR2": "NVARCHAR",
        "CHAR": "CHAR",
        "NCHAR": "NCHAR",
        "CLOB": "TEXT",
        "NCLOB": "TEXT",
        "BLOB": "BYTEA",
        "RAW": "BYTEA",
        "DATE": "TIMESTAMP",
        "TIMESTAMP": "TIMESTAMP",
        "BOOLEAN": "BOOLEAN",
    }

    def __init__(
        self,
        source_db: str,
        target_db: str,
    ):
        self.source_db = source_db.lower()
        self.target_db = target_db.lower()
        self.results: List[Dict[str, Any]] = []

        self._validate_databases()

    def _validate_databases(self) -> None:
        supported = {
            "oracle",
            "postgresql",
            "mysql",
            "sqlserver",
        }

        if self.source_db not in supported:
            raise ValueError(
                f"Unsupported source database: {self.source_db}"
            )

        if self.target_db not in supported:
            raise ValueError(
                f"Unsupported target database: {self.target_db}"
            )

    @staticmethod
    def normalize_type(datatype: str) -> str:
        """Extract base datatype name."""

        return (
            datatype.upper()
            .strip()
            .split("(")[0]
            .strip()
        )

    @staticmethod
    def extract_parameters(
        datatype: str,
    ) -> List[int]:
        """Extract precision, scale or length."""

        if "(" not in datatype or ")" not in datatype:
            return []

        parameters = datatype.split("(", 1)[1].split(")", 1)[0]

        values = []

        for value in parameters.split(","):
            value = value.strip()

            if value.isdigit():
                values.append(int(value))

        return values

    def suggest_target_type(
        self,
        source_type: str,
    ) -> str:
        """Suggest target datatype."""

        base_type = self.normalize_type(source_type)

        if self.target_db == "postgresql":
            mapping = {
                "NUMBER": "NUMERIC",
                "VARCHAR2": "VARCHAR",
                "NVARCHAR2": "VARCHAR",
                "CLOB": "TEXT",
                "NCLOB": "TEXT",
                "BLOB": "BYTEA",
                "RAW": "BYTEA",
                "BINARY_FLOAT": "REAL",
                "BINARY_DOUBLE": "DOUBLE PRECISION",
                "DATE": "TIMESTAMP",
            }

            return mapping.get(base_type, base_type)

        if self.target_db == "oracle":
            mapping = {
                "NUMERIC": "NUMBER",
                "VARCHAR": "VARCHAR2",
                "TEXT": "CLOB",
                "BYTEA": "BLOB",
                "DOUBLE PRECISION": "BINARY_DOUBLE",
                "BOOLEAN": "NUMBER(1)",
            }

            return mapping.get(base_type, base_type)

        if self.target_db == "mysql":
            mapping = {
                "NUMBER": "DECIMAL",
                "VARCHAR2": "VARCHAR",
                "CLOB": "LONGTEXT",
                "BLOB": "LONGBLOB",
                "BYTEA": "LONGBLOB",
                "DATE": "DATETIME",
            }

            return mapping.get(base_type, base_type)

        if self.target_db == "sqlserver":
            mapping = {
                "NUMBER": "DECIMAL",
                "NUMERIC": "DECIMAL",
                "VARCHAR2": "VARCHAR",
                "CLOB": "VARCHAR(MAX)",
                "TEXT": "VARCHAR(MAX)",
                "BYTEA": "VARBINARY(MAX)",
                "BLOB": "VARBINARY(MAX)",
                "DATE": "DATETIME2",
                "TIMESTAMP": "DATETIME2",
            }

            return mapping.get(base_type, base_type)

        return base_type

    def classify_risk(
        self,
        source_type: str,
        target_type: str,
        source_nullable: Optional[bool] = None,
        target_nullable: Optional[bool] = None,
    ) -> Dict[str, str]:

        source_base = self.normalize_type(source_type)
        target_base = self.normalize_type(target_type)

        recommended = self.suggest_target_type(source_type)

        source_params = self.extract_parameters(source_type)
        target_params = self.extract_parameters(target_type)

        risk = "LOW"
        status = "PASS"
        reason = "Datatype appears compatible."

        if source_base != target_base:

            if recommended != target_base:
                risk = "HIGH"
                status = "CRITICAL"
                reason = (
                    f"Datatype conversion required. "
                    f"Recommended target: {recommended}"
                )
            else:
                risk = "LOW"
                status = "PASS"
                reason = "Different datatype names with supported mapping."

        if source_params and target_params:

            source_length = source_params[0]
            target_length = target_params[0]

            if target_length < source_length:
                risk = "HIGH"
                status = "CRITICAL"
                reason = "Target datatype capacity is smaller."

            if len(source_params) > 1 and len(target_params) > 1:

                if target_params[1] < source_params[1]:
                    risk = "HIGH"
                    status = "CRITICAL"
                    reason = "Target numeric scale is smaller."

        elif source_params and not target_params:
            reason += " Target precision/length requires verification."

        if (
            source_nullable is not None
            and target_nullable is not None
            and source_nullable != target_nullable
        ):
            risk = "MEDIUM"
            status = "WARNING"
            reason = "Nullability differs between source and target."

        return {
            "risk": risk,
            "status": status,
            "reason": reason,
            "recommended_type": recommended,
        }

    def audit_column(
        self,
        table_name: str,
        column_name: str,
        source_type: str,
        target_type: str,
        source_nullable: Optional[bool] = None,
        target_nullable: Optional[bool] = None,
    ) -> Dict[str, Any]:

        assessment = self.classify_risk(
            source_type,
            target_type,
            source_nullable,
            target_nullable,
        )

        result = {
            "table": table_name,
            "column": column_name,
            "source_database": self.source_db,
            "target_database": self.target_db,
            "source_datatype": source_type,
            "target_datatype": target_type,
            **assessment,
        }

        self.results.append(result)

        return result

    def audit_columns(
        self,
        columns: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Audit multiple columns."""

        self.results = []

        for column in columns:
            self.audit_column(
                table_name=column["table"],
                column_name=column["column"],
                source_type=column["source_type"],
                target_type=column["target_type"],
                source_nullable=column.get("source_nullable"),
                target_nullable=column.get("target_nullable"),
            )

        return self.results

    def summary(self) -> Dict[str, int]:

        return {
            "total_columns": len(self.results),
            "passed": sum(
                item["status"] == "PASS"
                for item in self.results
            ),
            "warnings": sum(
                item["status"] == "WARNING"
                for item in self.results
            ),
            "critical": sum(
                item["status"] == "CRITICAL"
                for item in self.results
            ),
            "high_risk": sum(
                item["risk"] == "HIGH"
                for item in self.results
            ),
        }


if __name__ == "__main__":

    audit = DataTypeAudit(
        source_db="oracle",
        target_db="postgresql",
    )

    sample_columns = [
        {
            "table": "EMPLOYEES",
            "column": "EMP_ID",
            "source_type": "NUMBER(10,0)",
            "target_type": "NUMERIC(10,0)",
        },
        {
            "table": "EMPLOYEES",
            "column": "EMP_NAME",
            "source_type": "VARCHAR2(100)",
            "target_type": "VARCHAR(50)",
        },
        {
            "table": "EMPLOYEES",
            "column": "SALARY",
            "source_type": "NUMBER(12,2)",
            "target_type": "NUMERIC(12,2)",
        },
        {
            "table": "EMPLOYEES",
            "column": "RESUME",
            "source_type": "CLOB",
            "target_type": "TEXT",
        },
    ]

    results = audit.audit_columns(sample_columns)

    print("\nDATATYPE MIGRATION AUDIT")
    print("=" * 60)

    for result in results:
        print(
            f"{result['table']}.{result['column']} | "
            f"{result['status']} | "
            f"{result['risk']} | "
            f"{result['reason']}"
        )

    print("\nSUMMARY")
    print(audit.summary())
