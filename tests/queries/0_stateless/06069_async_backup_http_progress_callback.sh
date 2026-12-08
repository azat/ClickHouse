#!/usr/bin/env bash

CUR_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../shell_config.sh
. "$CUR_DIR"/../shell_config.sh

${CLICKHOUSE_CLIENT} -m --query "
DROP TABLE IF EXISTS tbl;
CREATE TABLE tbl (a UInt64) ENGINE = MergeTree() PARTITION BY a ORDER BY tuple();
INSERT INTO tbl SELECT number % 4 FROM numbers(100);
"

# The scalar subquery in PARTITION is executed in the background, after the HTTP handler
# which has set the progress callback for this query has already sent the response.
query="BACKUP TABLE tbl PARTITION tuple((SELECT toUInt64(count() % 4) FROM numbers(100000000))) TO Null ASYNC"
backup_operation_id=$(${CLICKHOUSE_CURL} -sS "${CLICKHOUSE_URL}" -d "${query}" | cut -f1)

# More requests, so the stack of the HTTP handler which served the BACKUP query is likely reused.
for _ in {1..20}; do
    ${CLICKHOUSE_CURL} -sS "${CLICKHOUSE_URL}" -d "SELECT 1 FORMAT Null"
done

while clickhouse_test_time_left; do
    current_status=$(${CLICKHOUSE_CLIENT} --query "SELECT status FROM system.backups WHERE id = '${backup_operation_id}'")
    if [ "${current_status}" != "CREATING_BACKUP" ]; then
        echo "${current_status}"
        break
    fi
    sleep 0.1
done

${CLICKHOUSE_CLIENT} --query "DROP TABLE tbl"
