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
];

struct Rules {
    scheme: Scheme,
    filters: Vec<(i32, Filter)>,
    exact: [HashMap<Vec<u8>, Vec<i32>>; FIELDS.len()],
    mask: u64,
}

fn compile(source: &str) -> Result<Rules, String> {
    let mut b = SchemeBuilder::new();
    for &name in FIELDS {
        let ty = match name {
            "ip.src" => Type::Ip,
            "ssl" => Type::Bool,
            "http.request.headers" | "http.request.uri.args" | "http.request.cookies" => Type::map(Type::array(Type::Bytes)),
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
    let scheme = b.build();
    let mut mask = 0;
    let mut filters = Vec::new();
    let mut exact: [HashMap<Vec<u8>, Vec<i32>>; FIELDS.len()] = Default::default();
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
        // Index only standalone byte-string equality. Wirefilter resolves literal escapes and types.
        if let LogicalExpr::Comparison(cmp) = ast.expression()
            && let IdentifierExpr::Field(field) = cmp.lhs_expr().identifier()
            && cmp.lhs_expr().indexes().is_empty()
            && let ComparisonOpExpr::Ordering {
                op: OrderingOp::Equal,
                rhs: ComparisonRhs::Literal(LiteralValue::Bytes(value)),
            } = cmp.operator()
        {
            exact[field.index()].entry(value.to_vec()).or_default().push(number);
            mask |= 1 << field.index();
            continue;
        }
        for (j, name) in FIELDS.iter().enumerate() {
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
            "ssl" => LhsValue::Bool(number(&mut buf) != 0),
            "http.request.headers" | "http.request.uri.args" | "http.request.cookies" => {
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
unsafe extern "C" fn waf_new(p: *const u8, n: usize, mask: *mut u64, err: *mut u8) -> *mut Rules {
    let result = catch_unwind(|| {
        let src = unsafe { std::slice::from_raw_parts(p, n) };
        compile(std::str::from_utf8(src).map_err(|e| e.to_string())?)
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
