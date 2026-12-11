import assert from 'node:assert/strict'
import dns from 'node:dns'
import { beforeEach, describe, it } from 'node:test'

import * as constants from '@haraka/constants'
import * as net_utils from '@haraka/net-utils'
import * as tlds from '@haraka/tld'
import {
  assertResult,
  callHook,
  dns as fixtures_dns,
  makeConnection,
  makePlugin,
} from '@haraka/test-fixtures'

const t = {}

describe('fcrdns: dns & ptr resolution', () => {
  beforeEach(async () => {
    await tlds.ready
    t.plugin = makePlugin('fcrdns')
    t.connection = makeConnection({ withTxn: true })
    await callHook(t.plugin, 'initialize_fcrdns', t.connection)
  })

  describe('do_dns_lookups', () => {
    const testIps = {
      '8.8.4.4': 'dns.google',
      '2001:4860:4860::8844': 'dns.google',
      '4.2.2.2': 'level3.net',
      '1.1.1.1': 'one.one',
    }

    for (const ip of Object.keys(testIps)) {
      it(`looks up ${ip}`, { timeout: 5000 }, async () => {
        t.connection.remote.ip = ip

        await new Promise((resolve) => {
          t.plugin.do_dns_lookups((rc, msg) => {
            const res = t.connection.results.get('fcrdns')
            assert.ok(new RegExp(testIps[ip]).test(res.fcrdns[0]))
            assert.equal(rc, undefined)
            assert.equal(msg, undefined)
            resolve()
          }, t.connection)
        })
      })
    }

    it('skips private IPs', async () => {
      t.connection.remote.is_private = true
      await callHook(t.plugin, 'do_dns_lookups', t.connection)
      assertResult(t.connection, t.plugin, 'skip', 'private_ip')
    })

    it('catch block calls handle_ptr_error on resolver failure', async () => {
      const origReverse = dns.promises.Resolver.prototype.reverse
      dns.promises.Resolver.prototype.reverse = async () => {
        throw Object.assign(new Error('nxdomain'), { code: 'ENOTFOUND' })
      }
      try {
        const { rc } = await callHook(t.plugin, 'do_dns_lookups', t.connection)
        assert.equal(rc, undefined) // reject.no_rdns is false by default
      } finally {
        dns.promises.Resolver.prototype.reverse = origReverse
      }
    })

    it('timer fires and denies when reject.no_rdns is true', async () => {
      const origReverse = dns.promises.Resolver.prototype.reverse
      dns.promises.Resolver.prototype.reverse = () => new Promise(() => {}) // never resolves
      t.plugin.cfg.main.timeout = 1
      t.plugin.cfg.reject.no_rdns = true
      try {
        const { rc } = await callHook(t.plugin, 'do_dns_lookups', t.connection)
        assert.equal(rc, constants.DENYSOFT)
      } finally {
        dns.promises.Resolver.prototype.reverse = origReverse
      }
      assertResult(t.connection, t.plugin, 'err', 'timeout')
    })

    it('timer fires without deny when whitelisted', async () => {
      const origReverse = dns.promises.Resolver.prototype.reverse
      dns.promises.Resolver.prototype.reverse = () => new Promise(() => {}) // never resolves
      t.plugin.cfg.main.timeout = 1
      t.plugin.cfg.reject.no_rdns = true
      t.connection.notes.rdns_access = 'white'
      try {
        const { rc } = await callHook(t.plugin, 'do_dns_lookups', t.connection)
        assert.equal(rc, undefined)
      } finally {
        dns.promises.Resolver.prototype.reverse = origReverse
      }
    })

    it('timer fires without deny when reject.no_rdns is false', async () => {
      const origReverse = dns.promises.Resolver.prototype.reverse
      dns.promises.Resolver.prototype.reverse = () => new Promise(() => {}) // never resolves
      t.plugin.cfg.main.timeout = 1
      t.plugin.cfg.reject.no_rdns = false
      try {
        const { rc } = await callHook(t.plugin, 'do_dns_lookups', t.connection)
        assert.equal(rc, undefined)
      } finally {
        dns.promises.Resolver.prototype.reverse = origReverse
      }
      assertResult(t.connection, t.plugin, 'err', 'timeout')
    })
  })

  describe('resolve_ptr_names', () => {
    const validCases = ['mail.theartfarm.com', 'smtp.gmail.com']

    for (const c of validCases) {
      it(`gets IPs for ${c}`, { timeout: 5000 }, async () => {
        const ptr_names = [c]
        await new Promise((resolve) => {
          t.plugin.resolve_ptr_names(ptr_names, t.connection, () => {
            assert.ok(
              t.connection.results.store.fcrdns.ptr_name_to_ip[c].length,
            )
            assert.equal(
              t.connection.results.store.fcrdns.ptr_name_has_ips,
              true,
            )
            resolve()
          })
        })
      })
    }

    it('ignores invalid host names', async () => {
      const ptr_names = ['mail.invalid']
      await new Promise((resolve) => {
        t.plugin.resolve_ptr_names(ptr_names, t.connection, () => {
          assert.equal(t.connection.results.store.fcrdns.other_ips.length, 0)
          resolve()
        })
      })
    })

    it('denies invalid TLD when reject.invalid_tld is true', async () => {
      t.plugin.cfg.reject.invalid_tld = true
      t.connection.remote.ip = '1.2.3.4'
      let rc, msg
      await t.plugin.resolve_ptr_names(
        ['bad.invalid'],
        t.connection,
        (r, m) => {
          rc = r
          msg = m
        },
      )
      assert.equal(rc, constants.DENY)
      assert.match(msg, /invalid TLD/)
    })

    it('populates invalid_tlds with offending PTR names (C1)', async () => {
      t.plugin.cfg.reject.invalid_tld = false
      t.connection.remote.ip = '1.2.3.4'
      await t.plugin.resolve_ptr_names(['bad.invalid'], t.connection, () => {})
      assert.deepEqual(t.connection.results.store.fcrdns.invalid_tlds, [
        'bad.invalid',
      ])
    })

    it('skips DENY for whitelisted connections with invalid TLD', async () => {
      t.plugin.cfg.reject.invalid_tld = true
      t.connection.remote.ip = '1.2.3.4'
      t.connection.notes.rdns_access = 'white'
      let rc
      await t.plugin.resolve_ptr_names(['bad.invalid'], t.connection, (r) => {
        rc = r
      })
      assert.equal(rc, undefined)
    })

    it('skips DENY for private IPs with invalid TLD', async () => {
      t.plugin.cfg.reject.invalid_tld = true
      t.connection.remote.ip = '10.0.0.1'
      let rc
      await t.plugin.resolve_ptr_names(['bad.invalid'], t.connection, (r) => {
        rc = r
      })
      assert.equal(rc, undefined)
    })

    it('records fail when forward lookup returns no IPs', async () => {
      const server = await fixtures_dns.start({ 'mail.example.com': {} })
      const restore = server.patch(net_utils)
      try {
        await t.plugin.resolve_ptr_names(
          ['mail.example.com'],
          t.connection,
          () => {},
        )
      } finally {
        restore()
        await server.close()
      }
      assertResult(t.connection, t.plugin, 'fail', /ptr_valid/)
    })
  })

  describe('handle_ptr_error', () => {
    for (const [code, reject, expected] of [
      [dns.NOTFOUND, false, undefined],
      [dns.NOTFOUND, true, constants.DENY],
      ['fake', false, undefined],
      ['fake', true, constants.DENYSOFT],
    ]) {
      it(`${code} reject=${reject}`, () => {
        const err = new Error('test')
        err.code = code
        t.plugin.cfg.reject.no_rdns = reject
        t.plugin.handle_ptr_error(t.connection, err, (rc) =>
          assert.equal(rc, expected),
        )
      })
    }

    it('whitelisted skips reject', () => {
      const err = new Error('test')
      err.code = dns.NOTFOUND
      t.plugin.cfg.reject.no_rdns = true
      t.connection.notes.rdns_access = 'white'
      t.plugin.handle_ptr_error(t.connection, err, (rc) =>
        assert.equal(rc, undefined),
      )
    })

    it('stores err for unknown DNS failures', () => {
      const err = new Error('boom')
      err.code = 'ETIMEOUT'

      t.plugin.handle_ptr_error(t.connection, err, (rc, msg) => {
        assert.equal(rc, undefined)
        assert.equal(msg, undefined)
      })

      const res = t.connection.results.get('fcrdns')
      if (Array.isArray(res.err)) {
        assert.ok(res.err.includes('ETIMEOUT'))
        return
      }
      assert.equal(res.err, 'ETIMEOUT')
    })

    for (const [code, expected] of [
      [dns.NOTFOUND, 'iprev=permerror'],
      [dns.SERVFAIL, 'iprev=temperror'],
    ]) {
      it(`${code} adds ${expected}`, () => {
        const iprev = []
        t.connection.auth_results = (r) => iprev.push(r)
        const err = new Error('test')
        err.code = code
        t.plugin.handle_ptr_error(t.connection, err, () => {})
        assert.deepEqual(iprev, [expected])
      })
    }

    it('null err is an unknown error', () => {
      t.plugin.cfg.reject.no_rdns = true
      t.plugin.handle_ptr_error(t.connection, null, (rc, msg) => {
        assert.equal(rc, constants.DENYSOFT)
        assert.match(msg, /unknown/)
      })
    })

    it('denies no-rdns when configured', () => {
      t.plugin.cfg.reject.no_rdns = true

      const err = new Error('missing')
      err.code = dns.NOTFOUND

      t.plugin.handle_ptr_error(t.connection, err, (rc) => {
        assert.equal(rc, constants.DENY)
      })
    })
  })
})
