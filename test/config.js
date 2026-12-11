import assert from 'node:assert/strict'
import { beforeEach, describe, it } from 'node:test'

import * as tlds from '@haraka/tld'
import { callHook, makeConnection, makePlugin } from '@haraka/test-fixtures'

const t = {}

describe('fcrdns: config & setup', () => {
  beforeEach(async () => {
    await tlds.ready
    t.plugin = makePlugin('fcrdns')
    t.connection = makeConnection({ withTxn: true })
    await callHook(t.plugin, 'initialize_fcrdns', t.connection)
  })

  it('loads', () => {
    assert.ok(t.plugin)
  })

  describe('initialize_fcrdns', () => {
    it('seeds deterministic result keys', () => {
      t.plugin.initialize_fcrdns(() => {}, t.connection)

      const res = t.connection.results.get('fcrdns')
      assert.ok(Array.isArray(res.fcrdns))
      assert.equal(res.has_rdns, false)
      assert.equal(typeof res.ptr_name_to_ip, 'object')
    })
  })

  describe('load_fcrdns_ini', () => {
    it('loads fcrdns.ini from config/fcrdns.ini', () => {
      t.plugin.load_fcrdns_ini()
      assert.ok(t.plugin.cfg)
    })

    it('initializes enabled boolean', () => {
      t.plugin.load_fcrdns_ini()
      assert.equal(t.plugin.cfg.reject.no_rdns, false, t.plugin.cfg)
    })

    it('falls back to plugin.timeout when cfg.main.timeout is NaN', () => {
      const origGet = t.plugin.config.get.bind(t.plugin.config)
      t.plugin.timeout = 45
      t.plugin.config.get = function (...args) {
        const cfg = origGet(...args)
        cfg.main.timeout = NaN
        return cfg
      }
      try {
        t.plugin.load_fcrdns_ini()
      } finally {
        t.plugin.config.get = origGet
      }
      assert.ok(!isNaN(t.plugin.cfg.main.timeout))
      assert.equal(t.plugin.cfg.main.timeout, 44)
    })

    it('hot-reload callback re-initialises cfg', () => {
      const origGet = t.plugin.config.get.bind(t.plugin.config)
      let hotReloadCb
      t.plugin.config.get = function (...args) {
        if (args[0] === 'fcrdns.ini') hotReloadCb = args[2]
        return origGet(...args)
      }
      try {
        t.plugin.load_fcrdns_ini()
      } finally {
        t.plugin.config.get = origGet
      }
      assert.equal(typeof hotReloadCb, 'function')
      hotReloadCb()
      assert.ok(t.plugin.cfg)
    })
  })
})
