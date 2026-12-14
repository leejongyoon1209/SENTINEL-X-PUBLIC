#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=nexus_db="$NEXUS_HR_DB_NAME" --set=nexus_user="$NEXUS_HR_DB_USER" --set=nexus_password="$NEXUS_HR_DB_PASSWORD" \
  --set=core_db="$SENTINEL_CORE_DB_NAME" --set=core_user="$SENTINEL_CORE_DB_USER" --set=core_password="$SENTINEL_CORE_DB_PASSWORD" <<-'SQL'
CREATE USER :"nexus_user" WITH PASSWORD :'nexus_password';
CREATE DATABASE :"nexus_db" OWNER :"nexus_user";
CREATE USER :"core_user" WITH PASSWORD :'core_password';
CREATE DATABASE :"core_db" OWNER :"core_user";
REVOKE CONNECT ON DATABASE :"nexus_db" FROM PUBLIC;
REVOKE CONNECT ON DATABASE :"core_db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"nexus_db" TO :"nexus_user";
GRANT CONNECT ON DATABASE :"core_db" TO :"core_user";
SQL
