import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the plugin', async () => {
    const plugin = await import('haraka-plugin-fcrdns')
    assert.equal(typeof plugin.register, 'function')
    assert.equal(typeof plugin.do_dns_lookups, 'function')
  })

  it('require() returns the same module, as plugin loaders do', async () => {
    const plugin = require('haraka-plugin-fcrdns')
    const esm = await import('haraka-plugin-fcrdns')
    assert.equal(plugin.do_dns_lookups, esm.do_dns_lookups)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('haraka-plugin-fcrdns/config/fcrdns.ini'), {
      code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    })
  })
})
