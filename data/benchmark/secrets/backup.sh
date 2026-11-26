#!/bin/sh
PGPASSWORD=$DB_PASS pg_dump -h db.internal -U backup app > /backups/app.sql
echo "backup done"
