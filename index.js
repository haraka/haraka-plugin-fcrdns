import dns from 'node:dns'
import net from 'node:net'

import * as net_utils from '@haraka/net-utils'
import * as tlds from '@haraka/tld'

const resolver = new dns.promises.Resolver()

export function register() {
  this.load_fcrdns_ini()

  this.register_hook('connect_init', 'initialize_fcrdns')
  this.register_hook('lookup_rdns', 'do_dns_lookups')
  this.register_hook('data', 'add_message_headers')
}

export function load_fcrdns_ini() {
  this.cfg = this.config.get(
    'fcrdns.ini',
    {
      booleans: [
        '-reject.no_rdns',
        '-reject.no_fcrdns',
        '-reject.invalid_tld',
        '-reject.generic_rdns',
      ],
    },
    () => {
      this.load_fcrdns_ini()
    },
  )

  if (isNaN(this.cfg.main.timeout)) {
    this.cfg.main.timeout = (this.timeout || 30) - 1 || 29
  }
}

export function initialize_fcrdns(next, connection) {
  // always init, so results.get is deterministic
  connection.results.add(this, {
    fcrdns: [], // PTR host names that resolve to this IP
    invalid_tlds: [], // rDNS names with invalid TLDs
    other_ips: [], // IPs from names that didn't match
    ptr_names: [], // Array of host names from PTR query
    ptr_multidomain: false, // Multiple host names in different domains
    has_rdns: false, // does IP have PTR records?
    ptr_name_has_ips: false, // PTR host has IP address(es)
    ptr_name_to_ip: {}, // host names and their IP addresses
    generic_rdns: false, // is_generic_rdns() classified this PTR generic
  })

  next()
}

/**
 * Looks up the A and AAAA records of each PTR name, then checks them for FCrDNS.
 * @param {string[]} ptr_names
 * @param {any} connection
 * @param {(code?: number, msg?: string) => void} next
 * @returns {Promise<void>}
 */
export async function resolve_ptr_names(ptr_names, connection, next) {
  const promises = []
  const forwardNames = []

  for (const ptr_domain of ptr_names) {
    if (!tlds.get_organizational_domain(ptr_domain.toLowerCase())) {
      connection.results.add(this, { fail: `valid_tld(${ptr_domain})` })
      connection.results.push(this, { invalid_tlds: ptr_domain })
      if (!this.cfg.reject.invalid_tld) continue
      if (this.is_whitelisted(connection)) continue
      if (net_utils.is_private_ip(connection.remote.ip)) continue
      return next(
        DENY,
        `client [${connection.remote.ip}] rejected; invalid TLD in rDNS (${ptr_domain})`,
      )
    }

    connection.logdebug(this, `PTRdomain: ${ptr_domain}`)

    forwardNames.push(ptr_domain.toLowerCase())
    promises.push(net_utils.getHostIPs(ptr_domain.toLowerCase()))
  }

  const ipsPerHost = await Promise.all(promises)
  const resultsByForwardName = {}
  for (const [i, { addrs }] of ipsPerHost.entries()) {
    const forwardName = forwardNames[i]
    resultsByForwardName[forwardName] = addrs
    if (addrs.length === 0) {
      connection.results.add(this, { fail: `ptr_valid(${forwardName})` })
    }
  }

  connection.results.add(this, { ptr_name_to_ip: resultsByForwardName })
  return this.check_fcrdns(connection, resultsByForwardName, next)
}

export async function do_dns_lookups(next, connection) {
  if (connection.remote.is_private) {
    connection.results.add(this, { skip: 'private_ip' })
    return next()
  }

  const rip = connection.remote.ip

  const timer = setTimeout(() => {
    connection.results.add(this, { err: 'timeout', emit: true })
    if (!this.cfg.reject.no_rdns) return nextOnce()
    if (this.is_whitelisted(connection)) return nextOnce()
    nextOnce(DENYSOFT, `client [${rip}] rDNS lookup timeout`)
  }, this.cfg.main.timeout * 1000)

  let calledNext = false

  function nextOnce(code, msg) {
    if (calledNext) return
    calledNext = true
    clearTimeout(timer)
    next(code, msg)
  }

  try {
    const ptr_names = await resolver.reverse(rip)
    if (calledNext) return // timed out

    connection.logdebug(this, `rdns.reverse(${rip})`)

    connection.results.add(this, { ptr_names })
    connection.results.add(this, { has_rdns: true })

    await this.resolve_ptr_names(ptr_names, connection, nextOnce)
  } catch (err) {
    this.handle_ptr_error(connection, err, nextOnce)
  }
}

export function add_message_headers(next, connection) {
  const txn = connection.transaction

  txn.remove_header('X-Haraka-FCrDNS')
  txn.remove_header('X-Haraka-rDNS-OtherIPs')

  const fcrdns = connection.results.get('fcrdns')
  if (!fcrdns) {
    connection.results.add(this, { err: 'no fcrdns results!?' })
    return next()
  }

  if (fcrdns.fcrdns?.length) {
    txn.add_header('X-Haraka-FCrDNS', fcrdns.fcrdns.join(' '))
  }
  if (fcrdns.other_ips?.length) {
    txn.add_header('X-Haraka-rDNS-OtherIPs', fcrdns.other_ips.join(' '))
  }
  next()
}

/**
 * @param {any} connection
 * @param {NodeJS.ErrnoException} err from the PTR lookup
 * @param {(code?: number, msg?: string) => void} next
 * @returns {void}
 */
export function handle_ptr_error(connection, err, next) {
  const rip = connection.remote.ip
  const errorCode = err?.code || 'unknown'

  switch (errorCode) {
    case dns.NOTFOUND:
    case dns.NXDOMAIN:
    case dns.NODATA:
      connection.results.add(this, { fail: 'has_rdns', emit: true })
      this.save_auth_results(connection)
      if (!this.cfg.reject.no_rdns) return next()
      if (this.is_whitelisted(connection)) return next()
      return next(DENY, `client [${rip}] rejected; no rDNS`)
  }

  connection.results.add(this, { err: errorCode })
  this.save_auth_results(connection)

  if (!this.cfg.reject.no_rdns) return next()
  if (this.is_whitelisted(connection)) return next()

  next(DENYSOFT, `client [${rip}] rDNS lookup error (${errorCode})`)
}

/**
 * @param {any} connection
 * @param {Record<string, string[]>} results each PTR name and its IPs
 * @param {(code?: number, msg?: string) => void} next
 * @returns {void}
 */
export function check_fcrdns(connection, results, next) {
  let last_domain
  for (const [fdom, ips] of Object.entries(results)) {
    if (!fdom) continue
    const org_domain = tlds.get_organizational_domain(fdom)

    if (last_domain && last_domain !== org_domain) {
      connection.results.add(this, { ptr_multidomain: true })
    } else {
      last_domain = org_domain
    }

    // FCrDNS? PTR -> (A | AAAA) 3. PTR comparison
    this.ptr_compare(ips, connection, fdom)

    // only set ptr_name_has_ips when the PTR resolved to >= 1 forward addresses.
    if (ips?.length) {
      connection.results.add(this, { ptr_name_has_ips: true })
    }

    const isGeneric = this.is_generic_rdns(connection, fdom)
    if (isGeneric) connection.results.add(this, { generic_rdns: true })
    if (
      isGeneric &&
      this.cfg.reject.generic_rdns &&
      !this.is_whitelisted(connection)
    ) {
      return next(
        DENY,
        `client ${fdom} [${connection.remote.ip}] rejected;` +
          ` generic rDNS, please use your ISPs SMTP relay`,
      )
    }
  }

  this.log_summary(connection)
  this.save_auth_results(connection)

  const r = connection.results.get('fcrdns')
  if (!r) return next()
  if (r.fcrdns?.length) return next()

  if (this.cfg.reject.no_fcrdns) {
    return next(DENY, 'Sorry, no FCrDNS match found')
  }
  next()
}

/**
 * @param {string[]} ip_list the IPs a PTR name resolves to
 * @param {any} connection
 * @param {string} domain the PTR name
 * @returns {boolean} the remote IP, or its IPv4 network, is in ip_list
 */
export function ptr_compare(ip_list, connection, domain) {
  if (!ip_list || !ip_list.length) return false

  if (ip_list.includes(connection.remote.ip)) {
    connection.results.add(this, { pass: 'fcrdns' })
    connection.results.push(this, { fcrdns: domain })
    return true
  }

  const ip_list_v4 = ip_list.filter(net.isIPv4)
  if (
    net.isIPv4(connection.remote.ip) &&
    ip_list_v4.length &&
    net_utils.same_ipv4_network(connection.remote.ip, ip_list_v4)
  ) {
    connection.results.add(this, { pass: 'fcrdns(net)' })
    connection.results.push(this, { fcrdns: domain })
    return true
  }

  for (const ip of ip_list) {
    connection.results.push(this, { other_ips: ip })
  }
  return false
}

/**
 * Adds the iprev Authentication-Results entry.
 * @param {any} connection
 * @returns {boolean | undefined} iprev passed, or undefined without results
 */
export function save_auth_results(connection) {
  const r = connection.results.get('fcrdns')
  if (!r) return

  if (r.fcrdns && r.fcrdns.length) {
    connection.auth_results('iprev=pass')
    return true
  }
  if (r.err?.length) {
    connection.auth_results('iprev=temperror')
    return false
  }
  if (!r.has_rdns) {
    connection.auth_results('iprev=permerror')
    return false
  }
  connection.auth_results('iprev=fail')
  return false
}

/**
 * @param {any} connection
 * @param {string | null | undefined} domain a PTR name
 * @returns {boolean} domain embeds the remote IP and isn't a static range
 */
export function is_generic_rdns(connection, domain) {
  if (!domain) return false

  if (!net_utils.is_ip_in_str(connection.remote.ip, domain)) {
    connection.results.add(this, { pass: 'is_generic_rdns' })
    return false
  }

  connection.results.add(this, { fail: 'is_generic_rdns' })

  const orgDom = tlds.get_organizational_domain(domain)
  if (!orgDom) {
    connection.loginfo(this, `no org domain for: ${domain}`)
    return false
  }

  const subdomain = domain.slice(0, -(orgDom.length + 1))
  if (/(?:static|business)/.test(subdomain)) {
    // Allow some obvious generic but static ranges
    // EHLO/HELO checks will still catch out hosts that use generic rDNS there
    connection.loginfo(this, 'allowing generic static rDNS')
    return false
  }

  return true
}

function hostNamesAsStr(list) {
  if (!list?.length) return ''
  if (list.length > 2) return `${list.slice(0, 2).join(',')}...`
  return list.join(',')
}

/**
 * @param {any} connection
 * @returns {void}
 */
export function log_summary(connection) {
  if (!connection) return // connection went away
  const r = connection.results.get('fcrdns')
  if (!r) return

  connection.loginfo(
    this,
    `ip=${connection.remote.ip} ` +
      ` rdns="${hostNamesAsStr(r.ptr_names)}" rdns_len=${r.ptr_names.length}` +
      ` fcrdns="${hostNamesAsStr(r.fcrdns)}" fcrdns_len=${r.fcrdns.length}` +
      ` other_ips_len=${r.other_ips.length} invalid_tlds=${r.invalid_tlds.length}` +
      ` generic_rdns=${r.generic_rdns ? 'true' : 'false'}`,
  )
}

/**
 * @param {any} connection
 * @returns {boolean} rdns_access whitelisted the connection
 */
export function is_whitelisted(connection) {
  return connection.notes.rdns_access === 'white'
}
