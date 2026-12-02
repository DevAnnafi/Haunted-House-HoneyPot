#!/usr/bin/env bash
# api-isolation-firewall.sh: keep the dashboard API's networks away from the host (T6.5).
#
# The api container is attached only to dashboard_net and web_net, both "internal: true".
# Docker gives such a network no route to the internet and blocks forwarding in and out of
# it, so the api cannot reach the internet, other networks or the honeypot. It does NOT stop
# the container from talking to the host itself: the bridge has an address on the host
# (for example 172.30.251.1), and a connection to it, or to the host's other addresses,
# arrives in the INPUT chain, where Docker adds nothing. That would let a compromised api
# reach anything bound to 0.0.0.0 on the host: the admin sshd, and the ports published by
# docker-proxy.
#
# This script closes that gap. It drops, in INPUT, every packet that enters the host from
# those two bridges, for IPv4 and IPv6:
#
#   INPUT: -i dashboard0 -m comment --comment hh-api-isolation -j DROP
#   INPUT: -i webnet0    -m comment --comment hh-api-isolation -j DROP
#
# Nothing legitimate is lost. Caddy-to-api and api-to-postgres traffic stays inside the
# bridge (FORWARD, not INPUT), and the containers use no service on the host. Published
# ports reach Caddy through edge_net and FORWARD, so they do not pass these rules either.
#
# The bridge names must be fixed, because at boot the networks do not exist yet and the
# script cannot ask Docker for them. docker-compose.yml sets them with the driver option
# com.docker.network.bridge.name (defaults dashboard0 and webnet0 below). When Docker is
# running, apply checks that the real networks use these names, because a rule that matches
# a name nothing uses would look protective and do nothing.
#
# Usage (as root, on the Linux Docker host):
#   bash scripts/api-isolation-firewall.sh [apply|remove|status]    default: apply
#   bash scripts/api-isolation-firewall.sh apply --before-docker     used by the systemd unit
#
# apply is idempotent. Rules are inserted at position 1 of INPUT, ahead of ufw or any other
# host rule that could accept the traffic first. Fail closed: apply needs both iptables and
# ip6tables and stops with an error if a rule can not be added, so the systemd unit fails
# and Docker does not start (docs/deployment.md). It does not touch the honeypot's rules
# (scripts/egress-firewall.sh).
#
# Boot order: the systemd unit in docs/deployment.md (step 15) runs "apply --before-docker"
# before docker.service (Before=, RequiredBy=, so a failure keeps Docker down), like the
# honeypot's egress unit (ADR-0007). INPUT exists before Docker does, so there is no chain to
# create first. --before-docker skips the Docker network cross-check, because the docker CLI
# would start Docker through docker.socket while docker.service waits for this unit, and the
# two would wait on each other. A plain "apply" runs the cross-check.
#
# Environment:
#   DASHBOARD_BRIDGE_IFACE  bridge of dashboard_net. Default dashboard0.
#   WEB_BRIDGE_IFACE        bridge of web_net. Default webnet0.
#   DASHBOARD_NET_NAME      Docker network name, for the cross-check.
#                           Default haunted-house-honeypot_dashboard_net.
#   WEB_NET_NAME            Default haunted-house-honeypot_web_net.
set -euo pipefail

DASHBOARD_BRIDGE="${DASHBOARD_BRIDGE_IFACE:-dashboard0}"
WEB_BRIDGE="${WEB_BRIDGE_IFACE:-webnet0}"
DASHBOARD_NET="${DASHBOARD_NET_NAME:-haunted-house-honeypot_dashboard_net}"
WEB_NET="${WEB_NET_NAME:-haunted-house-honeypot_web_net}"
BRIDGES=("$DASHBOARD_BRIDGE" "$WEB_BRIDGE")
NETWORKS=("$DASHBOARD_NET" "$WEB_NET")
TAG="hh-api-isolation"
FAMILIES=("iptables" "ip6tables")

log() { printf 'api-isolation: %s\n' "$*"; }
die() { printf 'api-isolation: ERROR: %s\n' "$*" >&2; exit 1; }
# -w waits for the xtables lock, which Docker also takes.
ipt() { local tool="$1"; shift; "$tool" -w "$@"; }

validate_bridge() {
  # Linux interface names are at most 15 characters. No spaces, slashes or leading dash,
  # so the value can never be read as an iptables option.
  [[ "$1" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$ ]] \
    || die "bridge name must be a valid interface name (max 15 characters), got '$1'"
}

check_docker_networks() {
  # If a network exists, its bridge name must be the one we filter.
  command -v docker >/dev/null 2>&1 || { log "note: docker CLI not found; skipping the network cross-check"; return 0; }
  local i actual
  for i in "${!NETWORKS[@]}"; do
    if actual="$(docker network inspect "${NETWORKS[$i]}" --format '{{index .Options "com.docker.network.bridge.name"}}' 2>/dev/null)"; then
      [ "$actual" = "${BRIDGES[$i]}" ] \
        || die "Docker network '${NETWORKS[$i]}' has bridge name '${actual:-<generated>}', not ${BRIDGES[$i]}. Set com.docker.network.bridge.name in docker-compose.yml and recreate the network (docker compose down; docker compose up -d)."
    else
      log "note: Docker network '${NETWORKS[$i]}' does not exist yet; skipping its cross-check"
    fi
  done
}

rule_args() { printf '%s\n' -i "$1" -m comment --comment "$TAG" -j DROP; }

apply() {
  local before_docker="$1" tool bridge changed
  for tool in "${FAMILIES[@]}"; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool not found"
  done
  for bridge in "${BRIDGES[@]}"; do validate_bridge "$bridge"; done
  [ "$DASHBOARD_BRIDGE" != "$WEB_BRIDGE" ] || die "the two bridge names must differ"
  if [ "$before_docker" -eq 1 ]; then
    log "--before-docker: skipping the Docker network cross-check"
  else
    check_docker_networks
  fi
  for tool in "${FAMILIES[@]}"; do
    changed=0
    for bridge in "${BRIDGES[@]}"; do
      mapfile -t args < <(rule_args "$bridge")
      if ! ipt "$tool" -C INPUT "${args[@]}" 2>/dev/null; then
        ipt "$tool" -I INPUT 1 "${args[@]}"
        changed=1
      fi
    done
    if [ "$changed" -eq 1 ]; then
      log "$tool: INPUT now drops everything from ${BRIDGES[*]}"
    else
      log "$tool: rules for ${BRIDGES[*]} already in place"
    fi
  done
}

remove() {
  local tool bridge
  for tool in "${FAMILIES[@]}"; do
    command -v "$tool" >/dev/null 2>&1 || { log "note: $tool not found, so there are no rules to remove"; continue; }
    for bridge in "${BRIDGES[@]}"; do
      mapfile -t args < <(rule_args "$bridge")
      while ipt "$tool" -C INPUT "${args[@]}" 2>/dev/null; do
        ipt "$tool" -D INPUT "${args[@]}"
      done
    done
    log "$tool: removed"
  done
  log "removed: the api containers can reach the host again"
}

status() {
  local tool
  for tool in "${FAMILIES[@]}"; do
    command -v "$tool" >/dev/null 2>&1 || { log "note: $tool not found"; continue; }
    log "$tool:"
    ipt "$tool" -n -v -L INPUT --line-numbers | grep -E "^Chain|^num|$TAG" || true
  done
}

main() {
  local action="${1:-apply}" before_docker=0
  if [ "$#" -gt 1 ]; then
    if [ "$#" -ne 2 ] || [ "$action" != "apply" ] || [ "$2" != "--before-docker" ]; then
      die "unexpected arguments. Usage: api-isolation-firewall.sh [apply [--before-docker]|remove|status]"
    fi
    before_docker=1
  fi
  [ "$(id -u)" -eq 0 ] || die "run as root (for example: sudo bash scripts/api-isolation-firewall.sh)"
  case "$action" in
    apply) apply "$before_docker" ;;
    remove) remove ;;
    status) status ;;
    *) die "unknown action '$action'. Use apply, remove or status." ;;
  esac
}
main "$@"
