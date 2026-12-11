import assert from 'node:assert/strict'
import { beforeEach, describe, it } from 'node:test'

import * as constants from '@haraka/constants'
import * as tlds from '@haraka/tld'
import { callHook, makeConnection, makePlugin } from '@haraka/test-fixtures'

const t = {}

describe('fcrdns: validation', () => {
  beforeEach(async () => {
    await tlds.ready
    t.plugin = makePlugin('fcrdns')
    t.connection = makeConnection({ withTxn: true })
    await callHook(t.plugin, 'initialize_fcrdns', t.connection)
  })

  describe('is_generic_rdns', () => {
    for (const [ip, host, expected] of [
      ['66.128.51.165', 'mail.theartfarm.com', false],
      ['188.34.255.136', 'dsl-188-34-255-136.asretelecom.net', true],
      ['76.121.96.159', 'c-76-121-96-159.hsd1.wa.comcast.net', true],
      ['76.121.96.159', 'c-76-121-96-159.business.wa.comcast.net', false],
      ['76.121.96.159', 'c-76-121-96-159.a.b.static.isp.example.com', false],
      ['76.121.96.159', 'c-76-121-96-159.staticnet.com', true],
      ['192.168.1.1', null, false],
      ['192.168.1.1', 'com', false],
      ['192.168.1.1', '', false],
      ['192.168.1.1', '192.168.1.1', false],
    ]) {
      it(String(host), () => {
        t.connection.remote.ip = ip
        assert.equal(expected, t.plugin.is_generic_rdns(t.connection, host))
      })
    }
  })

  describe('ptr_compare', () => {
    it('fail', () => {
      t.connection.remote.ip = '10.1.1.1'
      const iplist = ['10.0.1.1']
      assert.equal(
        false,
        t.plugin.ptr_compare(iplist, t.connection, 'foo.example.com'),
      )
    })

    it('pass exact', () => {
      t.connection.remote.ip = '10.1.1.1'
      const iplist = ['10.1.1.1']
      assert.equal(
        true,
        t.plugin.ptr_compare(iplist, t.connection, 'foo.example.com'),
      )
    })

    it('pass net', () => {
      t.connection.remote.ip = '10.1.1.1'
      const iplist = ['10.1.1.2']
      assert.equal(
        true,
        t.plugin.ptr_compare(iplist, t.connection, 'foo.example.com'),
      )
    })

    it('IPv6 remote skips the IPv4 network match', (tc) => {
      const errors = tc.mock.method(console, 'error', () => {})
      t.connection.remote.ip = '2001:db8::1'
      assert.equal(
        false,
        t.plugin.ptr_compare(['10.1.1.2'], t.connection, 'foo.example.com'),
      )
      assert.equal(errors.mock.callCount(), 0)
    })

    it('exact match passes and registers results', () => {
      t.connection.remote.ip = '10.1.2.3'

      const matched = t.plugin.ptr_compare(
        ['10.1.2.3'],
        t.connection,
        'mx.example.test',
      )

      assert.equal(matched, true)
      const res = t.connection.results.get('fcrdns')
      assert.ok(res.fcrdns.includes('mx.example.test'))
    })
  })

  describe('check_fcrdns', () => {
    it('fail, tolerate', () => {
      t.connection.remote.ip = '10.1.1.1'
      const results = { 'foo.example.com': [] }
      t.plugin.check_fcrdns(t.connection, results, (rc, msg) => {
        assert.equal(rc, undefined)
        assert.equal(msg, undefined)
      })
    })

    it('null host', () => {
      t.connection.remote.ip = '10.1.1.1'
      const results = { 'foo.example.com': ['', null] }
      t.plugin.check_fcrdns(t.connection, results, (rc, msg) => {
        assert.equal(rc, undefined)
        assert.equal(msg, undefined)
      })
    })

    it('denies generic_rdns when configured', () => {
      t.connection.remote.ip = '188.34.255.136'
      t.plugin.cfg.reject.generic_rdns = true
      const results = { 'dsl-188-34-255-136.asretelecom.net': [] }
      t.plugin.check_fcrdns(t.connection, results, (rc, msg) => {
        assert.equal(rc, constants.DENY)
        assert.ok(/generic rDNS/.test(msg))
      })
    })

    it('denies no_fcrdns when configured', () => {
      t.connection.remote.ip = '10.1.1.1'
      t.plugin.cfg.reject.no_fcrdns = true
      const results = { 'mail.example.com': ['10.2.2.3'] }
      t.plugin.check_fcrdns(t.connection, results, (rc, msg) => {
        assert.equal(rc, constants.DENY)
        assert.equal(msg, 'Sorry, no FCrDNS match found')
      })
    })

    it('detects ptr_multidomain', () => {
      t.connection.remote.ip = '10.1.1.1'
      const results = {
        'mail.example.com': ['10.1.1.1'],
        'smtp.other.net': ['10.1.1.1'],
      }
      t.plugin.check_fcrdns(t.connection, results, () => {})
      assert.equal(t.connection.results.store.fcrdns.ptr_multidomain, true)
    })

    it('does NOT set ptr_name_has_ips when PTR has no IPs', () => {
      t.connection.remote.ip = '10.1.1.1'
      const results = { 'foo.example.com': [] }
      t.plugin.check_fcrdns(t.connection, results, () => {})
      assert.equal(t.connection.results.store.fcrdns.ptr_name_has_ips, false)
    })

    it('sets ptr_name_has_ips true when PTR has IPs', () => {
      t.connection.remote.ip = '10.1.1.1'
      const results = { 'foo.example.com': ['10.1.1.1'] }
      t.plugin.check_fcrdns(t.connection, results, () => {})
      assert.equal(t.connection.results.store.fcrdns.ptr_name_has_ips, true)
    })

    it('tracks generic_rdns decision separately', () => {
      t.connection.remote.ip = '188.34.255.136'
      const results = { 'dsl-188-34-255-136.asretelecom.net': ['1.2.3.4'] }
      t.plugin.check_fcrdns(t.connection, results, () => {})
      assert.equal(t.connection.results.store.fcrdns.generic_rdns, true)
    })
  })
})
