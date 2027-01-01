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
db_connector.py

Multi-database connection manager for DB Migration Audit Toolkit.

Supported databases:
- Oracle
- PostgreSQL
- MySQL
- Microsoft SQL Server

Author: Sumit Gupta
Purpose: Database migration assessment and audit.
"""

import os
from contextlib import contextmanager
from typing import Optional, Dict, Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError, OperationalError
from sqlalchemy.engine import URL


class DatabaseConnector:
    """Manage database connections for migration auditing."""

    SUPPORTED_DATABASES = {
        "oracle",
        "postgresql",
        "mysql",
        "sqlserver",
    }

    def __init__(
        self,
        db_type: str,
        host: str,
        port: int,
        database: str,
        username: str,
        password: str,
        schema: Optional[str] = None,
        connect_timeout: int = 15,
        read_only: bool = True,
    ):
        self.db_type = db_type.lower()
        self.host = host
        self.port = port
        self.database = database
        self.username = username
        self.password = password
        self.schema = schema
        self.connect_timeout = connect_timeout
        self.read_only = read_only
        self.engine: Optional[Engine] = None

        self._validate_config()

    def _validate_config(self) -> None:
        """Validate database connection parameters."""

        if self.db_type not in self.SUPPORTED_DATABASES:
            raise ValueError(
                f"Unsupported database type: {self.db_type}"
            )

        if not self.host or not self.database or not self.username:
            raise ValueError(
                "Host, database/service name, and username are required."
            )

        if not 1 <= self.port <= 65535:
            raise ValueError("Invalid database port.")

        if self.connect_timeout <= 0:
            raise ValueError("Connection timeout must be positive.")

    def _build_url(self) -> URL:
        """Build SQLAlchemy connection URL safely."""

        drivers = {
            "oracle": "oracle+oracledb",
            "postgresql": "postgresql+psycopg2",
            "mysql": "mysql+pymysql",
            "sqlserver": "mssql+pyodbc",
        }

        driver = drivers[self.db_type]

        if self.db_type == "oracle":
            return URL.create(
                drivername=driver,
                username=self.username,
                password=self.password,
                host=self.host,
                port=self.port,
                database=self.database,
            )

        if self.db_type == "sqlserver":
            return URL.create(
                drivername=driver,
                username=self.username,
                password=self.password,
                host=self.host,
                port=self.port,
                database=self.database,
                query={
                    "driver": "ODBC Driver 18 for SQL Server",
                    "Encrypt": "yes",
                    "TrustServerCertificate": "no",
                },
            )

        return URL.create(
            drivername=driver,
            username=self.username,
            password=self.password,
            host=self.host,
            port=self.port,
            database=self.database,
        )

    def connect(self) -> Engine:
        """Create and validate SQLAlchemy engine."""

        if self.engine is not None:
            return self.engine

        try:
            connection_url = self._build_url()

            self.engine = create_engine(
                connection_url,
                pool_pre_ping=True,
                pool_size=5,
                max_overflow=2,
                pool_timeout=self.connect_timeout,
                connect_args=self._get_connect_args(),
            )

            with self.engine.connect() as connection:
                connection.execute(text("SELECT 1"))

            return self.engine

        except (SQLAlchemyError, ImportError) as exc:
            if self.engine is not None:
                self.engine.dispose()
                self.engine = None

            raise ConnectionError(
                f"Unable to connect to {self.db_type} database: "
                f"{type(exc).__name__}"
            ) from exc

    def _get_connect_args(self) -> Dict[str, Any]:
        """Return database-specific connection arguments."""

        if self.db_type == "oracle":
            return {
                "tcp_connect_timeout": self.connect_timeout
            }

        if self.db_type == "postgresql":
            return {
                "connect_timeout": self.connect_timeout
            }

        if self.db_type == "mysql":
            return {
                "connect_timeout": self.connect_timeout
            }

        return {
            "timeout": self.connect_timeout
        }

    @contextmanager
    def get_connection(self):
        """Provide a managed database connection."""

        if self.engine is None:
            self.connect()

        with self.engine.connect() as connection:
            yield connection

    def test_connection(self) -> Dict[str, Any]:
        """Test database connectivity."""

        try:
            with self.get_connection() as connection:
                connection.execute(text("SELECT 1"))

            return {
                "database": self.db_type,
                "status": "SUCCESS",
                "message": "Database connection established."
            }

        except Exception as exc:
            return {
                "database": self.db_type,
                "status": "FAILED",
                "message": (
                    f"Connection test failed: "
                    f"{type(exc).__name__}"
                )
            }

    def close(self) -> None:
        """Dispose database connection pool."""

        if self.engine is not None:
            self.engine.dispose()
            self.engine = None


def load_connector(db_type: str) -> DatabaseConnector:
    """Load database configuration from environment variables."""

    prefix = db_type.upper()

    required = [
        "HOST",
        "PORT",
        "NAME",
        "USER",
        "PASSWORD",
    ]

    values = {}

    for key in required:
        value = os.getenv(f"{prefix}_{key}")

        if not value:
            raise ValueError(
                f"Missing environment variable: {prefix}_{key}"
            )

        values[key] = value

    return DatabaseConnector(
        db_type=db_type,
        host=values["HOST"],
        port=int(values["PORT"]),
        database=values["NAME"],
        username=values["USER"],
        password=values["PASSWORD"],
        connect_timeout=int(
            os.getenv("DB_CONNECT_TIMEOUT", "15")
        ),
        read_only=True,
    )


if __name__ == "__main__":

    database_type = os.getenv("DB_TYPE", "oracle").lower()

    connector = load_connector(database_type)

    try:
        result = connector.test_connection()

        print("\nDatabase Connection Test")
        print("------------------------")
        for key, value in result.items():
            print(f"{key}: {value}")

    finally:
        connector.close()


