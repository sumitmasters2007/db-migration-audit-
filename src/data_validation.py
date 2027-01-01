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
data_validation.py

Row-level data validation for heterogeneous database migrations.

Compares source and target tables using primary keys and selected columns.
Uses streaming batches to reduce memory consumption.

Supported database engines:
    Oracle
    PostgreSQL
    MySQL
    Microsoft SQL Server

This module performs SELECT operations only.
"""

from decimal import Decimal, InvalidOperation
from datetime import date, datetime, time
import json
import math

from sqlalchemy import MetaData, Table, select


class DataValidationError(Exception):
    """Raised when data validation cannot be completed."""
    pass


class DataValidation:

    def __init__(
        self,
        source_engine,
        target_engine,
        source_schema=None,
        target_schema=None
    ):
        self.source_engine = source_engine
        self.target_engine = target_engine
        self.source_schema = source_schema
        self.target_schema = target_schema

    @staticmethod
    def _reflect_table(engine, table_name, schema=None):
        """Reflect a database table using SQLAlchemy."""

        metadata = MetaData()

        try:
            return Table(
                table_name,
                metadata,
                schema=schema,
                autoload_with=engine
            )
        except Exception as exc:
            raise DataValidationError(
                f"Unable to reflect table {schema}.{table_name}: {exc}"
            ) from exc

    @staticmethod
    def _normalize_value(value):
        """
        Normalize common database values for cross-platform comparison.

        None, binary data, decimal values, dates, and JSON values
        receive explicit handling.
        """

        if value is None:
            return None

        if isinstance(value, memoryview):
            return bytes(value)

        if isinstance(value, bytearray):
            return bytes(value)

        if isinstance(value, bytes):
            return value

        if isinstance(value, Decimal):
            return value.normalize()

        if isinstance(value, bool):
            return value

        if isinstance(value, float):
            if math.isnan(value):
                return "NaN"
            if math.isinf(value):
                return str(value)
            return Decimal(str(value)).normalize()

        if isinstance(value, (int,)):
            return Decimal(value).normalize()

        if isinstance(value, datetime):
            return value.isoformat()

        if isinstance(value, date):
            return value.isoformat()

        if isinstance(value, time):
            return value.isoformat()

        if isinstance(value, (dict, list)):
            return json.dumps(
                value,
                sort_keys=True,
                default=str,
                separators=(",", ":")
            )

        return value

    @classmethod
    def _values_equal(cls, source_value, target_value):
        """Compare normalized source and target values."""

        source_normalized = cls._normalize_value(source_value)
        target_normalized = cls._normalize_value(target_value)

        return source_normalized == target_normalized

    @staticmethod
    def _get_primary_keys(table):
        """Return primary-key column names in constraint order."""

        return [column.name for column in table.primary_key.columns]

    @staticmethod
    def _iter_rows(connection, table, columns, primary_keys, batch_size):
        """
        Stream rows ordered by primary key.

        The result is fetched in batches rather than loading the
        entire table into memory.
        """

        selected_columns = [table.c[name] for name in columns]
        primary_key_columns = [
            table.c[name] for name in primary_keys
        ]

        statement = (
            select(*selected_columns)
            .order_by(*primary_key_columns)
        )

        result = connection.execution_options(
            stream_results=True
        ).execute(statement)

        try:
            while True:
                batch = result.mappings().fetchmany(batch_size)

                if not batch:
                    break

                for row in batch:
                    row_data = dict(row)

                    key = tuple(
                        row_data[column]
                        for column in primary_keys
                    )

                    yield key, row_data

        finally:
            result.close()

    @staticmethod
    def _compare_keys(source_key, target_key):
        """
        Compare primary-key tuples.

        Database primary-key values must have compatible Python
        representations and ordering semantics.
        """

        try:
            if source_key < target_key:
                return -1

            if source_key > target_key:
                return 1

            return 0

        except TypeError as exc:
            raise DataValidationError(
                "Source and target primary-key values cannot be "
                "ordered consistently. Check datatype conversions "
                "and database collation settings."
            ) from exc

    def validate_table(
        self,
        table_name,
        selected_columns=None,
        batch_size=1000,
        max_mismatches=100
    ):
        """
        Validate records between source and target tables.

        Parameters:
            table_name:
                Table name in both databases.

            selected_columns:
                Columns to compare. If omitted, all common
                non-generated columns are compared, including PKs.

            batch_size:
                Number of rows fetched per batch.

            max_mismatches:
                Maximum number of detailed mismatch examples
                retained in the report. The comparison continues
                after this limit is reached.

        Returns:
            Dictionary containing validation statistics.
        """

        if batch_size <= 0:
            raise ValueError("batch_size must be greater than zero")

        if max_mismatches < 0:
            raise ValueError("max_mismatches cannot be negative")

        source_table = self._reflect_table(
            self.source_engine,
            table_name,
            self.source_schema
        )

        target_table = self._reflect_table(
            self.target_engine,
            table_name,
            self.target_schema
        )

        source_columns = set(source_table.c.keys())
        target_columns = set(target_table.c.keys())

        source_pk = self._get_primary_keys(source_table)
        target_pk = self._get_primary_keys(target_table)

        if not source_pk or not target_pk:
            raise DataValidationError(
                f"Table {table_name} must have a primary key "
                "in both databases."
            )

        if source_pk != target_pk:
            raise DataValidationError(
                f"Primary-key definitions differ for {table_name}. "
                f"Source: {source_pk}; Target: {target_pk}"
            )

        missing_columns = (
            set(source_pk) - source_columns
        ) | (
            set(source_pk) - target_columns
        )

        if missing_columns:
            raise DataValidationError(
                f"Primary-key columns missing: {sorted(missing_columns)}"
            )

        if selected_columns is None:
            columns_to_compare = sorted(
                source_columns.intersection(target_columns)
            )
        else:
            columns_to_compare = list(dict.fromkeys(selected_columns))

        if not columns_to_compare:
            raise DataValidationError(
                "No common columns available for comparison."
            )

        missing_source = set(columns_to_compare) - source_columns
        missing_target = set(columns_to_compare) - target_columns

        if missing_source or missing_target:
            raise DataValidationError(
                "Selected columns are not present in both tables. "
                f"Missing in source: {sorted(missing_source)}; "
                f"Missing in target: {sorted(missing_target)}"
            )

        # Always retrieve primary keys, even when the caller
        # excludes them from the comparison columns.
        if not set(source_pk).issubset(columns_to_compare):
            columns_to_compare = list(
                dict.fromkeys(source_pk + columns_to_compare)
            )

        statistics = {
            "table": table_name,
            "compared_rows": 0,
            "missing_target_rows": 0,
            "extra_target_rows": 0,
            "differing_rows": 0,
            "mismatch_details": [],
            "status": "PASS"
        }

        def record_mismatch(detail):
            if len(statistics["mismatch_details"]) < max_mismatches:
                statistics["mismatch_details"].append(detail)

        with (
            self.source_engine.connect() as source_connection,
            self.target_engine.connect() as target_connection
        ):

            source_iterator = iter(
                self._iter_rows(
                    source_connection,
                    source_table,
                    columns_to_compare,
                    source_pk,
                    batch_size
                )
            )

            target_iterator = iter(
                self._iter_rows(
                    target_connection,
                    target_table,
                    columns_to_compare,
                    target_pk,
                    batch_size
                )
            )

            source_record = next(source_iterator, None)
            target_record = next(target_iterator, None)

            while source_record is not None or target_record is not None:

                if source_record is None:
                    target_key, _ = target_record

                    statistics["extra_target_rows"] += 1

                    record_mismatch({
                        "type": "EXTRA_TARGET_ROW",
                        "primary_key": target_key
                    })

                    target_record = next(target_iterator, None)
                    continue

                if target_record is None:
                    source_key, _ = source_record

                    statistics["missing_target_rows"] += 1

                    record_mismatch({
                        "type": "MISSING_TARGET_ROW",
                        "primary_key": source_key
                    })

                    source_record = next(source_iterator, None)
                    continue

                source_key, source_data = source_record
                target_key, target_data = target_record

                key_comparison = self._compare_keys(
                    source_key,
                    target_key
                )

                if key_comparison < 0:

                    statistics["missing_target_rows"] += 1

                    record_mismatch({
                        "type": "MISSING_TARGET_ROW",
                        "primary_key": source_key
                    })

                    source_record = next(source_iterator, None)

                elif key_comparison > 0:

                    statistics["extra_target_rows"] += 1

                    record_mismatch({
                        "type": "EXTRA_TARGET_ROW",
                        "primary_key": target_key
                    })

                    target_record = next(target_iterator, None)

                else:

                    statistics["compared_rows"] += 1

                    differing_columns = []

                    for column in columns_to_compare:

                        if not self._values_equal(
                            source_data[column],
                            target_data[column]
                        ):
                            differing_columns.append(column)

                    if differing_columns:

                        statistics["differing_rows"] += 1

                        record_mismatch({
                            "type": "DATA_MISMATCH",
                            "primary_key": source_key,
                            "columns": differing_columns
                        })

                    source_record = next(source_iterator, None)
                    target_record = next(target_iterator, None)

        has_errors = any([
            statistics["missing_target_rows"],
            statistics["extra_target_rows"],
            statistics["differing_rows"]
        ])

        if has_errors:
            statistics["status"] = "CRITICAL"

        statistics["mismatch_examples_returned"] = len(
            statistics["mismatch_details"]
        )

        statistics["mismatch_examples_truncated"] = (
            statistics["missing_target_rows"]
            + statistics["extra_target_rows"]
            + statistics["differing_rows"]
            > len(statistics["mismatch_details"])
        )

        return statistics

    @staticmethod
    def generate_summary(results):
        """Generate an overall data-validation summary."""

        summary = {
            "tables_validated": len(results),
            "passed": 0,
            "failed": 0,
            "total_compared_rows": 0,
            "missing_target_rows": 0,
            "extra_target_rows": 0,
            "differing_rows": 0
        }

        for result in results:

            if result["status"] == "PASS":
                summary["passed"] += 1
            else:
                summary["failed"] += 1

            summary["total_compared_rows"] += (
                result["compared_rows"]
            )

            summary["missing_target_rows"] += (
                result["missing_target_rows"]
            )

            summary["extra_target_rows"] += (
                result["extra_target_rows"]
            )

            summary["differing_rows"] += (
                result["differing_rows"]
            )

        return summary


if __name__ == "__main__":

    from db_connector import load_connector

    source_connector = load_connector("SOURCE")
    target_connector = load_connector("TARGET")

    validator = DataValidation(
        source_engine=source_connector.engine,
        target_engine=target_connector.engine,
        source_schema="HR",
        target_schema="public"
    )

    result = validator.validate_table(
        table_name="EMPLOYEES",
        batch_size=1000,
        max_mismatches=50
    )

    print(json.dumps(result, indent=4, default=str))

    summary = validator.generate_summary([result])

    print("\nValidation Summary:")
    print(json.dumps(summary, indent=4))
