use base64::{Engine, engine::general_purpose::STANDARD};
use std::{collections::HashMap, net::IpAddr, panic::catch_unwind};
use wirefilter::*;

// Order matches the request encoder in main.go. Only referenced fields cross the ABI.
const FIELDS: &[&str] = &[
    "http.request.method",
    "http.request.uri.path",
    "http.request.uri.query",
    "http.request.uri",
    "http.host",
    "http.user_agent",
    "http.referer",
    "http.cookie",
    "http.request.scheme",
    "http.request.full_uri",
    "http.request.version",
    "ip.src",
    "ssl",
    "http.request.headers",
    "http.request.uri.args",
    "raw.http.request.uri.path",
    "raw.http.request.uri.query",
    "raw.http.request.uri",
    "http.request.cookies",
    "http.request.uri.path.extension",
    "raw.http.request.uri.path.extension",
    "raw.http.request.full_uri",
    "http.request.accepted_languages",
    "http.request.headers.names",
    "http.request.headers.values",
    "http.request.uri.args.names",
    "http.request.uri.args.values",
    "http.request.body.mime",
    "http.request.body.size",
    "http.request.body.raw",
    "http.request.body.truncated",
    "http.request.body.form",
    "http.request.body.multipart.filenames",
    "http.request.body.multipart.content_types",
    "http.request.body.form.names",
    "http.request.body.form.values",
    "ip.src.country",
    "ip.src.continent",
    "ip.src.asnum",
    "ip.src.city",
    "ip.src.region",
    "ip.src.is_in_european_union",
    "http.request.timestamp.sec",
    "http.request.timestamp.msec",
    "waf.utc.hour",
    "waf.utc.weekday",
    "waf.utc.minute",
    "cf.tls_version",
    "cf.tls_cipher",
    "cf.tls_client_auth.cert_presented",
    "cf.tls_client_auth.cert_verified",
    "cf.tls_client_auth.cert_subject_dn",
    "cf.tls_client_auth.cert_issuer_dn",
    "cf.tls_client_auth.cert_serial",
    "cf.tls_client_auth.cert_fingerprint_sha256",
    "raw.http.request.uri.args",
    "http.request.body.multipart",
    "http.request.body.multipart.names",
    "http.request.body.multipart.values",
    "waf.utc.date",
    "waf.utc.time",
    "waf.geo.found",
];

struct Rules {
    scheme: Scheme,
    filters: Vec<(i32, Filter)>,
    exact: [HashMap<Vec<u8>, Vec<i32>>; FIELDS.len()],
    mask: u64,
}

fn compile(source: &str, disabled: &[u8]) -> Result<Rules, String> {
    let mut b = SchemeBuilder::new();
    // Keep the original small execution context for ordinary policies.
    let count = FIELDS
        .iter()
        .rposition(|name| source.contains(*name))
        .map_or(19, |i| (i + 1).max(19));
    for &name in &FIELDS[..count] {
        let ty = match name {
            "ip.src" => Type::Ip,
            "ssl"
            | "http.request.body.truncated"
            | "ip.src.is_in_european_union"
            | "cf.tls_client_auth.cert_presented"
            | "cf.tls_client_auth.cert_verified"
            | "waf.geo.found" => Type::Bool,
            "http.request.body.size"
            | "ip.src.asnum"
            | "http.request.timestamp.sec"
            | "http.request.timestamp.msec"
            | "waf.utc.hour"
            | "waf.utc.weekday"
            | "waf.utc.minute" => Type::Int,
            "http.request.accepted_languages"
            | "http.request.headers.names"
            | "http.request.headers.values"
            | "http.request.uri.args.names"
            | "http.request.uri.args.values"
            | "http.request.body.multipart.filenames"
            | "http.request.body.multipart.content_types"
            | "http.request.body.form.names"
            | "http.request.body.form.values"
            | "http.request.body.multipart.names"
            | "http.request.body.multipart.values" => Type::array(Type::Bytes),
            "http.request.headers"
            | "http.request.uri.args"
            | "http.request.cookies"
            | "http.request.body.form"
            | "raw.http.request.uri.args"
            | "http.request.body.multipart" => Type::map(Type::array(Type::Bytes)),
            _ => Type::Bytes,
        };
        b.add_field(name, ty).unwrap();
    }
    let bytes = || SimpleFunctionParam {
        arg_kind: SimpleFunctionArgKind::Both,
        val_type: Type::Bytes,
    };
    let mut register = |name: &str, params, return_type, implementation| {
        b.add_function(
            name,
            SimpleFunctionDefinition {
                params,
                opt_params: Box::new([]),
                return_type,
                implementation,
            },
        )
        .unwrap();
    };
    register(
        "lower",
        Box::new([bytes()]),
        Type::Bytes,
        SimpleFunctionImpl::new(|args| {
            let LhsValue::Bytes(mut s) = args.next()?.ok()? else {
                return None;
            };
            if s.iter().any(u8::is_ascii_uppercase) {
                s.to_mut().make_ascii_lowercase();
            }
            Some(LhsValue::Bytes(s))
        }),
    );
    register(
        "upper",
        Box::new([bytes()]),
        Type::Bytes,
        SimpleFunctionImpl::new(|args| {
            let LhsValue::Bytes(mut s) = args.next()?.ok()? else {
                return None;
            };
            if s.iter().any(u8::is_ascii_lowercase) {
                s.to_mut().make_ascii_uppercase();
            }
            Some(LhsValue::Bytes(s))
        }),
    );
    register(
        "len",
        Box::new([bytes()]),
        Type::Int,
        SimpleFunctionImpl::new(|args| {
            let LhsValue::Bytes(s) = args.next()?.ok()? else {
                return None;
            };
            Some(LhsValue::Int(s.len() as i64))
        }),
    );
    for (name, f) in [
        (
            "starts_with",
            SimpleFunctionImpl::new(|args| {
                let (LhsValue::Bytes(s), LhsValue::Bytes(t)) =
                    (args.next()?.ok()?, args.next()?.ok()?)
                else {
                    return None;
                };
                Some(LhsValue::Bool(s.starts_with(&t)))
            }),
        ),
        (
            "ends_with",
            SimpleFunctionImpl::new(|args| {
                let (LhsValue::Bytes(s), LhsValue::Bytes(t)) =
                    (args.next()?.ok()?, args.next()?.ok()?)
                else {
                    return None;
                };
                Some(LhsValue::Bool(s.ends_with(&t)))
            }),
        ),
    ] {
        register(name, Box::new([bytes(), bytes()]), Type::Bool, f);
    }
    for (name, f) in [
        (
            "any",
            SimpleFunctionImpl::new(|args| {
                let LhsValue::Array(a) = args.next()?.ok()? else {
                    return None;
                };
                Some(LhsValue::Bool(
                    a.into_iter().any(|v| matches!(v, LhsValue::Bool(true))),
                ))
            }),
        ),
        (
            "all",
            SimpleFunctionImpl::new(|args| {
                let LhsValue::Array(a) = args.next()?.ok()? else {
                    return None;
                };
                Some(LhsValue::Bool(
                    a.into_iter().all(|v| matches!(v, LhsValue::Bool(true))),
                ))
            }),
        ),
    ] {
        register(
            name,
            Box::new([SimpleFunctionParam {
                arg_kind: SimpleFunctionArgKind::Field,
                val_type: Type::array(Type::Bool),
            }]),
            Type::Bool,
            f,
        );
    }
    let integer = || SimpleFunctionParam {
        arg_kind: SimpleFunctionArgKind::Literal,
        val_type: Type::Int,
    };
    let collection = |val_type| SimpleFunctionParam {
        arg_kind: SimpleFunctionArgKind::Field,
        val_type,
    };
    register(
        "has_key",
        Box::new([collection(Type::map(Type::array(Type::Bytes))), bytes()]),
        Type::Bool,
        SimpleFunctionImpl::new(|args| {
            let (LhsValue::Map(m), LhsValue::Bytes(k)) = (args.next()?.ok()?, args.next()?.ok()?)
            else {
                return None;
            };
            Some(LhsValue::Bool(m.get(&k).is_some()))
        }),
    );
    register(
        "has_value",
        Box::new([collection(Type::array(Type::Bytes)), bytes()]),
        Type::Bool,
        SimpleFunctionImpl::new(|args| {
            let (LhsValue::Array(a), v) = (args.next()?.ok()?, args.next()?.ok()?) else {
                return None;
            };
            Some(LhsValue::Bool(a.iter().any(|item| item == &v)))
        }),
    );
    register(
        "decode_base64",
        Box::new([bytes()]),
        Type::Bytes,
        SimpleFunctionImpl::new(|args| {
            let LhsValue::Bytes(v) = args.next()?.ok()? else {
                return None;
            };
            Some(LhsValue::Bytes(STANDARD.decode(&v).ok()?.into()))
        }),
    );
    register(
        "trim",
        Box::new([bytes()]),
        Type::Bytes,
        SimpleFunctionImpl::new(|args| {
            let LhsValue::Bytes(v) = args.next()?.ok()? else {
                return None;
            };
            Some(LhsValue::Bytes(v.trim_ascii().to_vec().into()))
        }),
    );
    register(
        "concat",
        Box::new([bytes(), bytes()]),
        Type::Bytes,
        SimpleFunctionImpl::new(|args| {
            let (LhsValue::Bytes(a), LhsValue::Bytes(b)) = (args.next()?.ok()?, args.next()?.ok()?)
            else {
                return None;
            };
            if a.len() + b.len() > 1048576 {
                return None;
            }
            let mut a = a.to_vec();
            a.extend_from_slice(&b);
            Some(LhsValue::Bytes(a.into()))
        }),
    );
    register(
        "coalesce",
        Box::new([bytes(), bytes()]),
        Type::Bytes,
        SimpleFunctionImpl::new(|args| args.next()?.ok().or_else(|| args.next()?.ok())),
    );
    register(
        "split",
        Box::new([bytes(), bytes()]),
        Type::array(Type::Bytes),
        SimpleFunctionImpl::new(|args| {
            let (LhsValue::Bytes(a), LhsValue::Bytes(b)) = (args.next()?.ok()?, args.next()?.ok()?)
            else {
                return None;
            };
            let sep = std::str::from_utf8(&b).ok()?;
            if sep.is_empty() {
                return None;
            }
            let mut parts = TypedArray::<Bytes>::new();
            for (i, p) in std::str::from_utf8(&a).ok()?.split(sep).enumerate() {
                if i >= 4096 {
                    return None;
                }
                parts.push(p.as_bytes().to_vec().into());
            }
            Some(parts.into())
        }),
    );
    macro_rules! lookup {
        ($name:literal,$ty:expr) => {
            register(
                $name,
                Box::new([bytes(), bytes()]),
                $ty,
                SimpleFunctionImpl::new(move |args| {
                    let (LhsValue::Bytes(body), LhsValue::Bytes(key)) =
                        (args.next()?.ok()?, args.next()?.ok()?)
                    else {
                        return None;
                    };
                    let json: serde_json::Value = serde_json::from_slice(&body).ok()?;
                    let k = std::str::from_utf8(&key).ok()?;
                    let v = if k.starts_with('/') {
                        json.pointer(k)?
                    } else {
                        json.get(k)?
                    };
                    if $ty == Type::Int {
                        Some(LhsValue::Int(v.as_i64()?))
                    } else {
                        Some(LhsValue::Bytes(v.as_str()?.as_bytes().to_vec().into()))
                    }
                }),
            );
        };
    }
    lookup!("lookup_json_string", Type::Bytes);
    lookup!("lookup_json_integer", Type::Int);
    macro_rules! network {
        ($name:literal,$v6:expr) => {
            register(
                $name,
                Box::new([collection(Type::Ip), integer()]),
                Type::Ip,
                SimpleFunctionImpl::new(move |args| {
                    let (LhsValue::Ip(ip), LhsValue::Int(n)) =
                        (args.next()?.ok()?, args.next()?.ok()?)
                    else {
                        return None;
                    };
                    let bits = if $v6 { 128 } else { 32 };
                    if !(0..=bits).contains(&n) || $v6 != ip.is_ipv6() {
                        return None;
                    }
                    let mask = u128::MAX.checked_shl((bits - n) as u32).unwrap_or(0);
                    Some(LhsValue::Ip(match ip {
                        IpAddr::V4(a) => IpAddr::V4((u32::from(a) & mask as u32).into()),
                        IpAddr::V6(a) => IpAddr::V6((u128::from(a) & mask).into()),
                    }))
                }),
            );
        };
    }
    network!("cidr", false);
    network!("cidr6", true);
    b.add_function(
        "url_decode",
        SimpleFunctionDefinition {
            params: Box::new([bytes()]),
            opt_params: Box::new([SimpleFunctionOptParam {
                arg_kind: SimpleFunctionArgKind::Literal,
                default_value: LhsValue::Bytes(b"".as_slice().into()),
            }]),
            return_type: Type::Bytes,
            implementation: SimpleFunctionImpl::new(|args| {
                let (LhsValue::Bytes(mut v), LhsValue::Bytes(flag)) =
                    (args.next()?.ok()?, args.next()?.ok()?)
                else {
                    return None;
                };
                for _ in 0..if flag.as_ref() == b"r" { 4 } else { 1 } {
                    let next = percent_encoding::percent_decode(&v).collect::<Vec<_>>();
                    if next.len() == v.len() {
                        break;
                    }
                    v = next.into();
                }
                Some(LhsValue::Bytes(v))
            }),
        },
    )
    .unwrap();
    b.add_function(
        "substring",
        SimpleFunctionDefinition {
            params: Box::new([bytes(), integer()]),
            opt_params: Box::new([SimpleFunctionOptParam {
                arg_kind: SimpleFunctionArgKind::Literal,
                default_value: LhsValue::Int(i64::MAX),
            }]),
            return_type: Type::Bytes,
            implementation: SimpleFunctionImpl::new(|args| {
                let (LhsValue::Bytes(v), LhsValue::Int(start), LhsValue::Int(end)) =
                    (args.next()?.ok()?, args.next()?.ok()?, args.next()?.ok()?)
                else {
                    return None;
                };
                let n = v.len() as i64;
                let index = |i: i64| {
                    if i < 0 {
                        (n + i).max(0) as usize
                    } else {
                        i.min(n) as usize
                    }
                };
                Some(LhsValue::Bytes(
                    v.get(index(start)..index(end))
                        .unwrap_or_default()
                        .to_vec()
                        .into(),
                ))
            }),
        },
    )
    .unwrap();
    let scheme = b.build();
    let mut mask = 0;
    let mut filters = Vec::new();
    let mut exact: [HashMap<Vec<u8>, Vec<i32>>; FIELDS.len()] =
        std::array::from_fn(|_| HashMap::new());
    let mut number = 0;
    for (i, line) in source.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let ast = scheme
            .parse(line)
            .map_err(|e| format!("line {}: {e}", i + 1))?;
        number += 1;
        if disabled.get(number as usize) == Some(&1) {
            continue;
        }
        // Index only standalone byte-string equality. Wirefilter resolves literal escapes and types.
        if let LogicalExpr::Comparison(cmp) = ast.expression()
            && let IdentifierExpr::Field(field) = cmp.lhs_expr().identifier()
            && cmp.lhs_expr().indexes().is_empty()
            && let ComparisonOpExpr::Ordering {
                op: OrderingOp::Equal,
                rhs: ComparisonRhs::Literal(LiteralValue::Bytes(value)),
            } = cmp.operator()
        {
            exact[field.index()]
                .entry(value.to_vec())
                .or_default()
                .push(number);
            mask |= 1 << field.index();
            continue;
        }
        for (j, name) in FIELDS[..count].iter().enumerate() {
            if ast.uses(name).unwrap() {
                mask |= 1 << j;
            }
        }
        filters.push((number, ast.compile()));
    }
    if number == 0 {
        return Err("no rules".into());
    }
    Ok(Rules {
        scheme,
        filters,
        exact,
        mask,
    })
}

fn number(buf: &mut &[u8]) -> usize {
    let (n, rest) = buf.split_at(4);
    *buf = rest;
    u32::from_le_bytes(n.try_into().unwrap()) as usize
}

fn read<'a>(buf: &mut &'a [u8]) -> &'a [u8] {
    let n = number(buf);
    let (data, rest) = buf.split_at(n);
    *buf = rest;
    data
}

fn check(r: &Rules, mut buf: &[u8], after: i32) -> Option<i32> {
    let next = |ids: &Vec<i32>| ids.get(ids.partition_point(|i| *i <= after)).copied();
    // Pure equality policies need neither a per-request execution context nor a scan.
    if r.filters.is_empty() {
        let mut hit = i32::MAX;
        let mut fields = r.mask;
        while fields != 0 {
            let index = fields.trailing_zeros() as usize;
            if let Some(rule) = r.exact[index].get(read(&mut buf)).and_then(next) {
                hit = hit.min(rule);
            }
            fields &= fields - 1;
        }
        return Some(if hit == i32::MAX { 0 } else { hit });
    }
    let mut ctx = ExecutionContext::new(&r.scheme);
    let mut hit = 0;
    for field in r.scheme.fields() {
        if r.mask & (1 << field.index()) == 0 {
            continue;
        }
        let value = match field.name() {
            "ip.src" => LhsValue::Ip(
                std::str::from_utf8(read(&mut buf))
                    .ok()?
                    .parse::<IpAddr>()
                    .ok()?,
            ),
            "ssl"
            | "http.request.body.truncated"
            | "ip.src.is_in_european_union"
            | "cf.tls_client_auth.cert_presented"
            | "cf.tls_client_auth.cert_verified"
            | "waf.geo.found" => LhsValue::Bool(number(&mut buf) != 0),
            "http.request.body.size"
            | "ip.src.asnum"
            | "http.request.timestamp.sec"
            | "http.request.timestamp.msec"
            | "waf.utc.hour"
            | "waf.utc.weekday"
            | "waf.utc.minute" => {
                let (n, rest) = buf.split_at(8);
                buf = rest;
                LhsValue::Int(i64::from_le_bytes(n.try_into().ok()?))
            }
            "http.request.accepted_languages"
            | "http.request.headers.names"
            | "http.request.headers.values"
            | "http.request.uri.args.names"
            | "http.request.uri.args.values"
            | "http.request.body.multipart.filenames"
            | "http.request.body.multipart.content_types"
            | "http.request.body.form.names"
            | "http.request.body.form.values"
            | "http.request.body.multipart.names"
            | "http.request.body.multipart.values" => {
                let mut a = TypedArray::<Bytes>::new();
                for _ in 0..number(&mut buf) {
                    a.push(read(&mut buf).into());
                }
                a.into()
            }
            "http.request.headers"
            | "http.request.uri.args"
            | "http.request.cookies"
            | "http.request.body.form"
            | "raw.http.request.uri.args"
            | "http.request.body.multipart" => {
                let mut m = TypedMap::new();
                for _ in 0..number(&mut buf) {
                    let k = read(&mut buf);
                    let mut a = TypedArray::<Bytes>::new();
                    for _ in 0..number(&mut buf) {
                        a.push(read(&mut buf).into());
                    }
                    m.insert(k.into(), a);
                }
                m.into()
            }
            _ => {
                let bytes = read(&mut buf);
                if let Some(rule) = r.exact[field.index()].get(bytes).and_then(next) {
                    if rule == 1 {
                        return Some(1);
                    }
                    if hit == 0 || rule < hit {
                        hit = rule;
                    }
                }
                LhsValue::Bytes(bytes.into())
            }
        };
        ctx.set_field_value(field, value).ok()?;
    }
    let start = r.filters.partition_point(|(id, _)| *id <= after);
    for (index, filter) in &r.filters[start..] {
        if hit != 0 && *index > hit {
            break;
        }
        if filter.execute(&ctx).ok()? {
            return Some(*index);
        }
    }
    Some(hit)
}

// Inputs are borrowed only during each call. Caddy owns the handle until cleanup.
#[unsafe(no_mangle)]
unsafe extern "C" fn waf_new(
    p: *const u8,
    n: usize,
    flags: *const u8,
    size: usize,
    mask: *mut u64,
    err: *mut u8,
) -> *mut Rules {
    let result = catch_unwind(|| {
        let src = unsafe { std::slice::from_raw_parts(p, n) };
        compile(
            std::str::from_utf8(src).map_err(|e| e.to_string())?,
            unsafe { std::slice::from_raw_parts(flags, size) },
        )
    })
    .unwrap_or_else(|_| Err("rule compilation failed".into()));
    match result {
        Ok(r) => {
            unsafe { *mask = r.mask };
            Box::into_raw(Box::new(r))
        }
        Err(msg) => {
            unsafe { std::ptr::copy_nonoverlapping(msg.as_ptr(), err, msg.len().min(4095)) };
            std::ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn waf_check(r: *const Rules, p: *const u8, n: usize, after: i32) -> i32 {
    catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        check(&*r, std::slice::from_raw_parts(p, n), after)
    }))
    .ok()
    .flatten()
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn waf_free(r: *mut Rules) {
    unsafe { drop(Box::from_raw(r)) }
}
