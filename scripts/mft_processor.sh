#!/bin/bash
set -euo pipefail

UPLOADED_FILE="${1:-${SFTPGO_EVENT_TARGET_PATH:-}}"
PARTNER_USER="${2:-${SFTPGO_EVENT_USERNAME:-unknown_partner}}"
AUDIT_LOG="/var/lib/sftpgo/logs/mft_audit.jsonl"
EXPECTED_SIGNER_FPR="ECC273CC31C9A02A692EBC3E4E9DA5D7A4D63576"

if [[ -z "$UPLOADED_FILE" || ! -f "$UPLOADED_FILE" ]]; then
    NOW_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    echo "{\"timestamp\":\"$NOW_UTC\",\"status\":\"ENV_ERROR\",\"detail\":\"Missing file path arg1='$UPLOADED_FILE'\"}" >> "$AUDIT_LOG"
    exit 1
fi

GPG_STATUS=$(mktemp)
trap 'rm -f "$GPG_STATUS"' EXIT

FILENAME=$(basename "$UPLOADED_FILE")
CORRELATION_ID=$(uuidgen || date +%s%N)
export GNUPGHOME="/var/lib/sftpgo/keys/gnupg"

STAGING_DIR="/var/lib/sftpgo/erp-staging"
QUARANTINE_DIR="/var/lib/sftpgo/quarantine"
OUTBOUND_DIR="/srv/sftpgo/data/acme_inbound/outbound"

log_event() {
    local status="$1"
    local message="$2"
    local sha256="${3:-NONE}"
    local ts
    local entry
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    entry="{\"timestamp\":\"$ts\",\"correlation_id\":\"$CORRELATION_ID\",\"partner\":\"$PARTNER_USER\",\"file\":\"$FILENAME\",\"status\":\"$status\",\"sha256\":\"$sha256\",\"detail\":\"$message\"}"
    echo "$entry" >> "$AUDIT_LOG"
}

# 1. Enforce PGP Encryption Policy
if [[ "$FILENAME" != *.pgp ]]; then
    mv "$UPLOADED_FILE" "$QUARANTINE_DIR/$FILENAME"
    log_event "QUARANTINED" "Rejected unencrypted file upload"
    exit 0
fi

BASE_NAME="${FILENAME%.pgp}"
DECRYPTED_FILE="$STAGING_DIR/$BASE_NAME"

# 2. Decrypt & Verify Sender Signature Fingerprint
if gpg --batch --yes --trust-model always --status-file "$GPG_STATUS" --output "$DECRYPTED_FILE" --decrypt "$UPLOADED_FILE" 2>/dev/null; then
    if grep -q "^\[GNUPG:\] VALIDSIG .* $EXPECTED_SIGNER_FPR" "$GPG_STATUS"; then
        FILE_HASH=$(sha256sum "$DECRYPTED_FILE" | awk '{print $1}')
        rm -f "$UPLOADED_FILE"
        log_event "SUCCESS" "Verified VALIDSIG fingerprint, decrypted, and routed to ERP staging" "$FILE_HASH"

        # 3. Generate Closed-Loop EDI 997 Functional Acknowledgment & Encrypt for Partner Pickup
        ACK_RAW="/tmp/ACK997_$BASE_NAME"
        ACK_PGP="$OUTBOUND_DIR/ACK997_${BASE_NAME}.pgp"
        EDI_DATE=$(date -u +%y%m%d)
        EDI_LONG_DATE=$(date -u +%Y%m%d)
        EDI_TIME=$(date -u +%H%M)

        cat << ACK_EOF > "$ACK_RAW"
ISA*00*          *00*          *ZZ*GLOBALRETAIL   *ZZ*ACMEMFG        *${EDI_DATE}*${EDI_TIME}*U*00401*000000997*0*P*>~
GS*FA*GLOBALRETAIL*ACMEMFG*${EDI_LONG_DATE}*${EDI_TIME}*997*X*004010~
ST*997*0001~
AK1*PO*101~
AK9*A*1*1*1~
SE*4*0001~
GE*1*997~
IEA*1*000000997~
ACK_EOF
        gpg --batch --yes --trust-model always --armor             --local-user "mft@globalretail.com"             --recipient "edi@acmemfg.com"             --output "$ACK_PGP"             --sign --encrypt "$ACK_RAW"
        rm -f "$ACK_RAW"
        log_event "ACK_SENT" "Generated signed & encrypted EDI 997 acknowledgment in partner outbound folder" "$FILE_HASH"
    else
        rm -f "$DECRYPTED_FILE"
        mv "$UPLOADED_FILE" "$QUARANTINE_DIR/$FILENAME"
        log_event "SECURITY_ALERT" "Rejected payload: missing or unauthorized sender signature"
        exit 0
    fi
else
    mv "$UPLOADED_FILE" "$QUARANTINE_DIR/$FILENAME"
    log_event "DECRYPTION_FAILED" "PGP decryption failed"
    exit 0
fi
