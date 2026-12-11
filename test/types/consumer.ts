import * as fcrdns from 'haraka-plugin-fcrdns'

const conn = { remote: { ip: '192.0.2.1' }, notes: {} }
const matched: boolean = fcrdns.ptr_compare(
  ['192.0.2.1'],
  conn,
  'mail.example.com',
)
const generic: boolean = fcrdns.is_generic_rdns(conn, 'mail.example.com')
const whitelisted: boolean = fcrdns.is_whitelisted(conn)
const iprev: boolean | undefined = fcrdns.save_auth_results(conn)

const hooks: Array<(...args: any[]) => unknown> = [
  fcrdns.register,
  fcrdns.load_fcrdns_ini,
  fcrdns.initialize_fcrdns,
  fcrdns.do_dns_lookups,
  fcrdns.add_message_headers,
  fcrdns.resolve_ptr_names,
  fcrdns.handle_ptr_error,
  fcrdns.check_fcrdns,
  fcrdns.log_summary,
]

// @ts-expect-error ptr_names is a string array
fcrdns.resolve_ptr_names('mail.example.com', conn, () => {})

export { matched, generic, whitelisted, iprev, hooks }
