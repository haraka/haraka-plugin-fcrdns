import assert from 'node:assert/strict'
import { beforeEach, describe, it } from 'node:test'

import * as tlds from '@haraka/tld'
import { callHook, makeConnection, makePlugin } from '@haraka/test-fixtures'

const t = {}

describe('fcrdns: results & headers', () => {
  beforeEach(async () => {
    await tlds.ready
    t.plugin = makePlugin('fcrdns')
    t.connection = makeConnection({ withTxn: true })
    await callHook(t.plugin, 'initialize_fcrdns', t.connection)
  })

  describe('save_auth_results', () => {
    it('fcrdns fail', () => {
      t.connection.results.add(t.plugin, { pass: 'fcrdns' })
      assert.equal(false, t.plugin.save_auth_results(t.connection))
    })

    it('fcrdns pass', () => {
      t.connection.results.push(t.plugin, { fcrdns: 'example.com' })
      assert.equal(true, t.plugin.save_auth_results(t.connection))
    })

    it('iprev=fail when rdns but no fcrdns match', () => {
      t.connection.results.add(t.plugin, { has_rdns: true })
      assert.equal(false, t.plugin.save_auth_results(t.connection))
    })

    it('maps err to iprev temperror', () => {
      t.connection.results.add(t.plugin, { has_rdns: true })
      t.connection.results.add(t.plugin, { err: 'ETIMEOUT' })

      const result = t.plugin.save_auth_results(t.connection)

      assert.equal(result, false)
    })

    it('iprev=temperror when the PTR lookup errors', () => {
      const iprev = []
      t.connection.auth_results = (r) => iprev.push(r)
      t.connection.results.add(t.plugin, { err: 'ESERVFAIL' })
      t.plugin.save_auth_results(t.connection)
      assert.deepEqual(iprev, ['iprev=temperror'])
    })
  })

  describe('add_message_headers', () => {
    it('handles missing fcrdns results', () => {
      const conn = makeConnection({ withTxn: true })
      t.plugin.add_message_headers((rc) => assert.equal(rc, undefined), conn)
    })

    it('removes message headers', () => {
      t.connection.transaction.add_header('X-Haraka-FCrDNS', 'example.com')
      t.connection.transaction.add_header('X-Haraka-rDNS-OtherIPs', '1.2.3.4')

      t.plugin.add_message_headers((rc, msg) => {
        const fcrdns = t.connection.transaction.header.get('X-Haraka-FCrDNS')
        const other_ips = t.connection.transaction.header.get(
          'X-Haraka-rDNS-OtherIPs',
        )
        assert.equal(fcrdns, '')
        assert.equal(other_ips, '')
        assert.equal(rc, undefined)
        assert.equal(msg, undefined)
      }, t.connection)
    })

    it('adds message headers', () => {
      t.connection.results.push('fcrdns', { fcrdns: 'mail.example.com' })
      t.connection.results.push('fcrdns', { fcrdns: 'example.com' })
      t.connection.results.push('fcrdns', { other_ips: '1.2.3.4' })

      t.plugin.add_message_headers((rc, msg) => {
        const fcrdns = t.connection.transaction.header.get('X-Haraka-FCrDNS')
        const other_ips = t.connection.transaction.header.get(
          'X-Haraka-rDNS-OtherIPs',
        )
        assert.equal(fcrdns, 'mail.example.com example.com')
        assert.equal(other_ips, '1.2.3.4')
        assert.equal(rc, undefined)
        assert.equal(msg, undefined)
      }, t.connection)
    })
  })
})
