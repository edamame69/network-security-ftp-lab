#!/bin/bash
# bench.sh - Đo hiệu năng truyền tệp FTP / FTPS / SFTP (chạy trên Kali, đi qua GW)
#
#   RUNS=0 ./bench.sh        kiểm tra nhanh: mỗi tổ hợp chạy 1 lần, in lỗi nếu có
#   ./bench.sh               đo thật: 1 lần làm nóng + 5 lần đo cho mỗi tổ hợp
#   DRY=1 ./bench.sh         chạy thử vòng lặp, không truyền gì
#
# Biến môi trường (đều có giá trị mặc định):
#   HOST RUNS BDIR KEY SFTP_PORT FTP_PORT CASES PROTOS DIRS FTP_PASS
#
# Quy ước:
#   ftp / ftps     : curl, tài khoản demouser, tệp nằm ở thư mục home (/)
#   sftp-curl      : curl (libssh2), tài khoản sftpuser, tệp ở /upload
#   sftp-ssh       : OpenSSH sftp, thuật toán mã hóa mặc định
#   sftp-ssh-aes   : OpenSSH sftp, ép aes256-gcm để cùng cipher với FTPS
export LC_ALL=C
set -u

HOST=${HOST:-172.16.115.140}
RUNS=${RUNS:-5}
BDIR=${BDIR:-$HOME/bench}
KEY=${KEY:-$HOME/.ssh/id_ed25519_sftp}
SFTP_PORT=${SFTP_PORT:-2222}
FTP_PORT=${FTP_PORT:-21}
CASES=${CASES:-"tiny 1MB 10MB 100MB small"}
PROTOS=${PROTOS:-"ftp ftps sftp-curl sftp-ssh sftp-ssh-aes"}
DIRS=${DIRS:-"down up"}
DRY=${DRY:-0}
OUT=${OUT:-$BDIR/results-$(date +%Y%m%d-%H%M%S).csv}
TMP=/dev/shm/bench_dl

size_of() {
  case $1 in
    tiny) echo 1024 ;; 1MB) echo 1048576 ;; 10MB) echo 10485760 ;;
    100MB) echo 104857600 ;; small) echo 1024000 ;;   # small = 100 tệp x 10 KB
  esac
}
file_of() {
  case $1 in
    tiny) echo f1KB.bin ;; 1MB) echo f1MB.bin ;; 10MB) echo f10MB.bin ;; 100MB) echo f100MB.bin ;;
  esac
}

cu() { curl -sS --connect-timeout 10 --max-time 600 "$@"; }

sftp_ssh() {  # $1 = tệp batch; $2 = proto
  local cipher=()
  [ "$2" = sftp-ssh-aes ] && cipher=(-o Ciphers=aes256-gcm@openssh.com)
  sftp -q -b "$1" -P "$SFTP_PORT" -i "$KEY" "${cipher[@]}" -o IdentitiesOnly=yes \
       -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
       "sftpuser@$HOST"
}

xfer() {  # $1=proto $2=dir(down|up) $3=case
  local proto=$1 dir=$2 cs=$3 f tag
  f=$(file_of "$cs"); tag=${proto//-/_}
  if [ "$DRY" = 1 ]; then sleep 0.01; return 0; fi
  mkdir -p "$TMP"
  case $proto in
    ftp|ftps)
      local opt=(-u "demouser:$FTP_PASS"); [ "$proto" = ftps ] && opt+=(--ssl-reqd -k)
      local base="ftp://$HOST:$FTP_PORT"
      if [ "$dir" = down ]; then
        if [ "$cs" = small ]; then cu "${opt[@]}" -o "$TMP/s_#1.bin" "$base/small/f[001-100].bin"
        else cu "${opt[@]}" -o "$TMP/dl.bin" "$base/$f"; fi
      else
        if [ "$cs" = small ]; then cu "${opt[@]}" --ftp-create-dirs -T "$BDIR/small/f[001-100].bin" "$base/up_small_$tag/"
        else cu "${opt[@]}" -T "$BDIR/$f" "$base/u_${tag}_$cs.bin"; fi
      fi ;;
    sftp-curl)
      local opt=(-k --key "$KEY" --pubkey "$KEY.pub" -u sftpuser:)
      local base="sftp://$HOST:$SFTP_PORT/upload"
      if [ "$dir" = down ]; then
        if [ "$cs" = small ]; then cu "${opt[@]}" -o "$TMP/s_#1.bin" "$base/small/f[001-100].bin"
        else cu "${opt[@]}" -o "$TMP/dl.bin" "$base/$f"; fi
      else
        if [ "$cs" = small ]; then cu "${opt[@]}" --ftp-create-dirs -T "$BDIR/small/f[001-100].bin" "$base/up_small_$tag/"
        else cu "${opt[@]}" -T "$BDIR/$f" "$base/u_${tag}_$cs.bin"; fi
      fi ;;
    sftp-ssh|sftp-ssh-aes)
      local b="$BDIR/.batch"
      if [ "$dir" = down ]; then
        if [ "$cs" = small ]; then echo "get /upload/small/f*.bin $TMP/" > "$b"
        else echo "get /upload/$f $TMP/dl.bin" > "$b"; fi
      else
        if [ "$cs" = small ]; then
          printf -- '-mkdir /upload/up_small_%s\nput %s/small/f*.bin /upload/up_small_%s/\n' "$tag" "$BDIR" "$tag" > "$b"
        else echo "put $BDIR/$f /upload/u_${tag}_$cs.bin" > "$b"; fi
      fi
      sftp_ssh "$b" "$proto" ;;
    *) echo "proto không hợp lệ: $proto" >&2; return 99 ;;
  esac
}

measure() {  # đặt SECS và RC
  local s=$EPOCHREALTIME
  xfer "$@" >/dev/null 2>"$BDIR/.last.err"; RC=$?
  local e=$EPOCHREALTIME
  SECS=$(awk -v s="$s" -v e="$e" 'BEGIN{printf "%.4f", e-s}')
}

verify_dl() {  # kiểm tra SHA-256 của lần tải làm nóng
  local cs=$1 f exp got
  [ "$DRY" = 1 ] && return
  [ "$cs" = small ] && return
  f=$(file_of "$cs")
  exp=$(awk -v f="$f" '$2==f{print $1}' "$BDIR/SHA256SUMS" 2>/dev/null)
  got=$(sha256sum "$TMP/dl.bin" 2>/dev/null | awk '{print $1}')
  if [ -n "$exp" ] && [ "$exp" = "$got" ]; then echo "$2,$cs,OK" >> "$BDIR/integrity.txt"
  else echo "$2,$cs,SAI" >> "$BDIR/integrity.txt"; fi
}

mkdir -p "$BDIR"
if [ "$DRY" != 1 ] && [ -z "${FTP_PASS:-}" ]; then read -rsp "Mật khẩu demouser: " FTP_PASS; echo; fi
: "${FTP_PASS:=}"

if [ "$DRY" != 1 ]; then
  {
    echo "ngay: $(date -Is)"; echo "kernel: $(uname -r)"; echo "cpu: $(nproc) nhan"
    echo "curl: $(curl --version | head -1)"; echo "ssh: $(ssh -V 2>&1)"
    echo "luu y: sftp-curl dung libssh2, cipher do libssh2 chon"
  } > "$BDIR/env.txt"
  : > "$BDIR/integrity.txt"
fi

read -r -a PR <<<"$PROTOS"
n=${#PR[@]}
echo "run,warm,proto,dir,case,bytes,seconds,rc" > "$OUT"
echo "Ghi kết quả vào: $OUT"
echo "Giao thức: $PROTOS | tệp: $CASES | hướng: $DIRS | $RUNS lần đo + 1 lần làm nóng"

for ((r=0; r<=RUNS; r++)); do
  warm=0; [ $r -eq 0 ] && warm=1
  for cs in $CASES; do
    for d in $DIRS; do
      for ((i=0; i<n; i++)); do
        p=${PR[$(( (i + r) % n ))]}          # xoay vòng thứ tự giao thức mỗi lần chạy
        measure "$p" "$d" "$cs"
        echo "$r,$warm,$p,$d,$cs,$(size_of "$cs"),$SECS,$RC" >> "$OUT"
        printf 'lần %d/%d  %-13s %-4s %-6s %8ss  rc=%s\n' "$r" "$RUNS" "$p" "$d" "$cs" "$SECS" "$RC"
        if [ "$RC" -ne 0 ]; then echo "    lỗi: $(head -c 200 "$BDIR/.last.err" | tr '\n' ' ')"; fi
        if [ $warm -eq 1 ] && [ "$d" = down ] && [ "$RC" -eq 0 ]; then verify_dl "$cs" "$p"; fi
      done
    done
  done
done

echo "Xong. Chạy: python3 bench_stats.py $OUT"
[ -s "$BDIR/integrity.txt" ] && { echo "--- Kiểm tra SHA-256 các tệp tải về (lần làm nóng) ---"; sort "$BDIR/integrity.txt"; }
exit 0
