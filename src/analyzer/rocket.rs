//! Rocket route extraction. A route is declared by an attribute on its handler
//! (`#[get("/<id>")]`) and becomes reachable only where it is mounted
//! (`rocket.mount("/base", routes![a, b])`), so the two are joined here:
//!
//! * The attribute gives the method and path. Dynamic segments (`<id>`, `<rest..>`) are normalised
//!   to `{id}` and the query part (`?<q>`) is dropped, since it is not part of the path shape.
//! * Every `.mount(prefix, routes![..])` call, wherever it appears (a builder chain, a variable, a
//!   fairing's `on_ignite`), mounts its handlers under `prefix`. A handler mounted twice is two routes.
//! * A handler with a route attribute that nothing mounts is still reported, at its own path and
//!   with a diagnostic, because the mount may live in a crate that was not analysed.
//! * Authorization attribute macros of the `*-grants` library family (`#[protect("ROLE")]`) are
//!   verified gates, recognised only through their resolved import.
//!
//! Fairings (`.attach(..)`) are not evidence: Rocket fairings cannot terminate or reject a request.
//! Output is the same `Route` model every other framework produces.
use super::*;

pub(super) struct Extracted {
    pub routes: Vec<Route>,
    pub diagnostics: Vec<registration::Diagnostic>,
}

struct AttrRoute {
    methods: Vec<String>,
    path: String,
    line: usize,
}

struct Mount {
    prefix: String,
    handlers: Vec<syn::Path>,
    /// Where the `mount` call is written; names in `handlers` resolve in `handler_ctx`, which is the
    /// called function's own scope when the list came from `mount(.., module::routes())`.
    ctx: Ctx,
    handler_ctx: Ctx,
    /// Handlers declared inside the function that mounts them (`on_ignite`-style fairings).
    locals: HashMap<String, ItemFn>,
    application: String,
    line: usize,
}

#[derive(Clone)]
struct Ctx {
    file: PathBuf,
    crate_key: PathBuf,
    module: Vec<String>,
}

const METHODS: [&str; 7] = ["get", "put", "post", "delete", "patch", "head", "options"];

/// Authorization attribute macros that reject callers lacking the listed authorities with a 403,
/// recognised only through the resolved import (`use rocket_grants::protect;`).
pub(super) const PROTECT_MACROS: [&str; 10] = [
    "rocket_grants::protect",
    "rocket_grants::proc_macro::protect",
    "actix_web_grants::protect",
    "actix_web_grants::proc_macro::protect",
    "poem_grants::protect",
    "poem_grants::proc_macro::protect",
    "protect_axum::protect",
    "protect_axum::proc_macro::protect",
    "protect_salvo::protect",
    "protect_salvo::proc_macro::protect",
];

/// A file written against Rocket alone. The Actix visitor reads a bare `#[get("/x")]` as an Actix
/// attribute route, which is how every `#[macro_use] extern crate rocket;` file looks to it, so
/// running it there would add an unprefixed duplicate of each mounted route.
pub(super) fn is_rocket_only(syntax: &syn::File) -> bool {
    fn scan(token: proc_macro2::TokenTree, rocket: &mut bool, other: &mut bool) {
        match token {
            proc_macro2::TokenTree::Ident(ident) => {
                let name = ident.to_string();
                *rocket |= name == "rocket" || name.starts_with("rocket_");
                *other |= name.starts_with("actix") || name == "axum";
            }
            proc_macro2::TokenTree::Group(group) => group.stream().into_iter().for_each(|t| scan(t, rocket, other)),
            _ => {}
        }
    }
    let (mut rocket, mut other) = (false, false);
    syntax.to_token_stream().into_iter().for_each(|t| scan(t, &mut rocket, &mut other));
    rocket && !other
}

fn mentions_rocket(syntax: &syn::File) -> bool {
    is_rocket_only(syntax)
}

fn string_literal(expr: &Expr) -> Option<(String, usize)> {
    match expr {
        Expr::Lit(ExprLit { lit: Lit::Str(value), .. }) => Some((value.value(), value.span().start().line)),
        Expr::Paren(inner) => string_literal(&inner.expr),
        _ => None,
    }
}

/// `/<id>/edit?<flag>` becomes `/{id}/edit`; `<rest..>` becomes `{rest}`.
fn normalize_uri(uri: &str) -> String {
    let path = uri.split('?').next().unwrap_or("");
    let segments: Vec<String> = path
        .split('/')
        .map(|segment| match segment.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            Some(name) => format!("{{{}}}", name.trim_end_matches("..")),
            None => segment.to_string(),
        })
        .collect();
    join_paths("", &segments.join("/"))
}

fn route_attribute(attribute: &syn::Attribute) -> Option<AttrRoute> {
    let segments: Vec<String> = attribute.path().segments.iter().map(|s| s.ident.to_string()).collect();
    if !(segments.len() == 1 || (segments.len() == 2 && segments[0] == "rocket")) {
        return None;
    }
    let name = segments.last()?.as_str();
    let args = attribute
        .parse_args_with(syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated)
        .ok()?;
    if METHODS.contains(&name) {
        let (path, line) = string_literal(args.first()?)?;
        return Some(AttrRoute { methods: vec![name.to_uppercase()], path: normalize_uri(&path), line });
    }
    if name == "route" {
        // `#[route(GET, uri = "/p")]`, `path = ".."` in Rocket 0.4, several methods, or just a path,
        // which answers every method.
        if let Some((path, line)) = args.first().and_then(string_literal) {
            return Some(AttrRoute { methods: vec!["ANY".into()], path: normalize_uri(&path), line });
        }
        let methods: Vec<String> = args
            .iter()
            .map_while(|arg| match arg {
                Expr::Path(p) => p.path.get_ident().map(|i| i.to_string().to_uppercase()),
                _ => None,
            })
            .collect();
        if methods.is_empty() {
            return None;
        }
        let (path, line) = args.iter().skip(methods.len()).find_map(|arg| match arg {
            Expr::Assign(assign) if matches!(&*assign.left, Expr::Path(p) if p.path.is_ident("uri") || p.path.is_ident("path")) => string_literal(&assign.right),
            _ => None,
        })?;
        return Some(AttrRoute { methods, path: normalize_uri(&path), line });
    }
    None
}

/// The authorities a `#[protect(..)]`-style attribute demands: `protect("A", "B")` needs both,
/// `any("A", "B")` either. `ty = ..` and `expr = ..` only tighten the check and are ignored.
fn protect_authorities(attribute: &syn::Attribute) -> Option<Vec<String>> {
    let args = attribute
        .parse_args_with(syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated)
        .ok()?;
    let mut values = Vec::new();
    for arg in &args {
        match arg {
            Expr::Lit(ExprLit { lit: Lit::Str(value), .. }) => values.push(value.value()),
            Expr::Call(call) => {
                for inner in &call.args {
                    if let Expr::Lit(ExprLit { lit: Lit::Str(value), .. }) = inner {
                        values.push(value.value());
                    }
                }
            }
            _ => {}
        }
    }
    values.sort();
    values.dedup();
    (!values.is_empty()).then_some(values)
}

fn context(definition: &HandlerDefinition) -> Ctx {
    Ctx { file: definition.file.clone(), crate_key: definition.crate_key.clone(), module: definition.module.clone() }
}

fn identity(definition: &HandlerDefinition) -> String {
    format!("{}:{}:{}", definition.file.display(), definition.name, definition.function.sig.ident.span().start().line)
}

/// `routes![a, b::c]`, with or without a `rocket::` prefix.
fn routes_macro(expr: &Expr) -> Option<Vec<syn::Path>> {
    let Expr::Macro(mac) = expr else { return None };
    if mac.mac.path.segments.last()?.ident != "routes" {
        return None;
    }
    let paths = mac
        .mac
        .parse_body_with(syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated)
        .ok()?;
    Some(paths.into_iter().collect())
}

struct Mounts<'a> {
    index: &'a HandlerIndex,
    ctx: Ctx,
    application: String,
    locals: HashMap<String, ItemFn>,
    found: Vec<Mount>,
    diagnostics: Vec<registration::Diagnostic>,
}

/// Functions declared inside a body, by name: `routes![counts]` may name one of them.
struct LocalFns(HashMap<String, ItemFn>);

impl<'ast> Visit<'ast> for LocalFns {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if node.attrs.iter().any(|a| route_attribute(a).is_some()) {
            self.0.insert(node.sig.ident.to_string(), node.clone());
        }
    }
}

impl<'ast> Visit<'ast> for Mounts<'_> {
    fn visit_item_fn(&mut self, _: &'ast ItemFn) {}

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if node.method == "mount" && node.args.len() >= 2 {
            let line = node.span().start().line;
            let prefix = string_literal(&node.args[0]);
            let direct = routes_macro(&node.args[1]).map(|handlers| (handlers, self.ctx.clone()));
            let handlers = direct.or_else(|| self.followed_routes(&node.args[1]));
            match (prefix, handlers) {
                (Some((prefix, _)), Some((handlers, handler_ctx))) => self.found.push(Mount {
                    prefix: normalize_uri(&prefix),
                    handlers,
                    ctx: self.ctx.clone(),
                    locals: if handler_ctx.file == self.ctx.file && handler_ctx.module == self.ctx.module { self.locals.clone() } else { HashMap::new() },
                    handler_ctx,
                    application: self.application.clone(),
                    line,
                }),
                (None, _) => self.diagnostic(line, "Mount prefix is not a supported string literal"),
                (_, None) => self.diagnostic(line, "Mounted routes are not a `routes![..]` list this analysis can follow; its routes are not reported"),
            }
        }
        visit::visit_expr_method_call(self, node);
    }
}

impl Mounts<'_> {
    fn diagnostic(&mut self, line: usize, message: &str) {
        self.diagnostics.push(registration::Diagnostic {
            code: "unsupported_registration".into(),
            file: self.ctx.file.clone(),
            line,
            message: message.into(),
        });
    }

    /// `mount("/api", api::routes())` where that function returns `routes![..]`. The names inside
    /// it belong to the callee's module, not to the mount call's.
    fn followed_routes(&self, expr: &Expr) -> Option<(Vec<syn::Path>, Ctx)> {
        let Expr::Call(call) = expr else { return None };
        let Expr::Path(path) = &*call.func else { return None };
        let target = HandlerTarget::Path {
            segments: path.path.segments.iter().map(|s| s.ident.to_string()).collect(),
            leading_colon: path.path.leading_colon.is_some(),
        };
        let definition = self.index.resolve_handler(&self.ctx.crate_key, &self.ctx.module, &target).0?;
        match definition.function.block.stmts.last()? {
            Stmt::Expr(tail, None) => routes_macro(tail).map(|handlers| (handlers, context(definition))),
            _ => None,
        }
    }
}

/// A handler a `routes![..]` entry names: an indexed function, or one declared in the mounting body.
struct Handler<'a> {
    name: String,
    attrs: &'a [syn::Attribute],
    evidence: Vec<AuthEvidence>,
    file: PathBuf,
    ctx: Ctx,
    id: String,
    resolution: HandlerResolution,
}

pub(super) fn extract(files: &[(ModuleKey, PathBuf, syn::File)], index: &HandlerIndex) -> Extracted {
    let rocket_files: HashSet<&Path> =
        files.iter().filter(|(_, _, syntax)| mentions_rocket(syntax)).map(|(_, path, _)| path.as_path()).collect();
    let definitions: Vec<&HandlerDefinition> =
        index.definitions.iter().filter(|d| d.owner.is_none() && rocket_files.contains(d.file.as_path())).collect();

    let mut diagnostics = Vec::new();
    let mut mounts = Vec::new();
    let visit_body = |ctx: Ctx, name: &str, block: &Block, mounts: &mut Vec<Mount>, diagnostics: &mut Vec<registration::Diagnostic>| {
        let mut locals = LocalFns(HashMap::new());
        locals.visit_block(block);
        let mut visitor = Mounts {
            index,
            application: format!("rocket:{}:{}", ctx.file.display(), name),
            ctx,
            locals: locals.0,
            found: Vec::new(),
            diagnostics: Vec::new(),
        };
        visitor.visit_block(block);
        mounts.extend(visitor.found);
        diagnostics.extend(visitor.diagnostics);
    };
    for definition in &definitions {
        visit_body(context(definition), &definition.name, &definition.function.block, &mut mounts, &mut diagnostics);
    }
    // Methods of impls for external traits (`Fairing::on_ignite`) are not in the handler index.
    for (file, lexical, item) in &index.pending_impls {
        if !rocket_files.contains(file.as_path()) {
            continue;
        }
        for member in &item.items {
            if let syn::ImplItem::Fn(method) = member {
                let ctx = Ctx { file: file.clone(), crate_key: lexical.0.clone(), module: lexical.1.clone() };
                visit_body(ctx, &method.sig.ident.to_string(), &method.block, &mut mounts, &mut diagnostics);
            }
        }
    }

    let mut routes = Vec::new();
    let mut mounted = HashSet::new();
    for mount in &mounts {
        for path in &mount.handlers {
            let name = path.get_ident().map(|i| i.to_string());
            let local = name.as_ref().and_then(|name| mount.locals.get(name));
            let indexed = if local.is_none() {
                let target = HandlerTarget::Path {
                    segments: path.segments.iter().map(|s| s.ident.to_string()).collect(),
                    leading_colon: path.leading_colon.is_some(),
                };
                index.resolve_handler(&mount.handler_ctx.crate_key, &mount.handler_ctx.module, &target).0.filter(|d| d.owner.is_none())
            } else {
                None
            };
            let handler = match (local, indexed) {
                (Some(item), _) => Handler {
                    name: item.sig.ident.to_string(),
                    attrs: &item.attrs,
                    evidence: handler_evidence(&mount.ctx.file, item),
                    file: mount.ctx.file.clone(),
                    ctx: mount.ctx.clone(),
                    id: format!("{}:local:{}", mount.ctx.file.display(), item.sig.ident.span().start().line),
                    resolution: HandlerResolution::Local,
                },
                (None, Some(definition)) => {
                    let ctx = context(definition);
                    let own = HandlerTarget::Path { segments: vec![definition.name.clone()], leading_colon: false };
                    Handler {
                        name: definition.name.clone(),
                        attrs: &definition.function.attrs,
                        evidence: definition.evidence.clone(),
                        file: definition.file.clone(),
                        id: identity(definition),
                        resolution: index.resolve_handler(&ctx.crate_key, &ctx.module, &own).1,
                        ctx,
                    }
                }
                (None, None) => {
                    diagnostics.push(registration::Diagnostic {
                        code: "unsupported_registration".into(),
                        file: mount.ctx.file.clone(),
                        line: mount.line,
                        message: format!("Mounted handler `{}` could not be resolved to a function; its route is not reported", path.to_token_stream().to_string().replace(' ', "")),
                    });
                    continue;
                }
            };
            let Some(attr) = handler.attrs.iter().find_map(route_attribute) else {
                diagnostics.push(registration::Diagnostic {
                    code: "unsupported_registration".into(),
                    file: mount.ctx.file.clone(),
                    line: mount.line,
                    message: format!("Mounted function `{}` has no supported route attribute; its route is not reported", handler.name),
                });
                continue;
            };
            mounted.insert(handler.id.clone());
            routes.extend(build_routes(index, &handler, &attr, &mount.prefix, &mount.application));
        }
    }

    for definition in definitions {
        if mounted.contains(&identity(definition)) {
            continue;
        }
        let Some(attr) = definition.function.attrs.iter().find_map(route_attribute) else { continue };
        diagnostics.push(registration::Diagnostic {
            code: "missing_route_context".into(),
            file: definition.file.clone(),
            line: attr.line,
            message: "Route declaration has no verified application mount; effective scope and middleware context may be incomplete".into(),
        });
        let ctx = context(definition);
        let own = HandlerTarget::Path { segments: vec![definition.name.clone()], leading_colon: false };
        let handler = Handler {
            name: definition.name.clone(),
            attrs: &definition.function.attrs,
            evidence: definition.evidence.clone(),
            file: definition.file.clone(),
            id: identity(definition),
            resolution: index.resolve_handler(&ctx.crate_key, &ctx.module, &own).1,
            ctx,
        };
        let application = format!("declaration:{}:{}:{}", definition.file.display(), definition.module.join("::"), definition.name);
        routes.extend(build_routes(index, &handler, &attr, "", &application));
    }
    Extracted { routes, diagnostics }
}

/// Evidence from authorization attribute macros on a handler (`#[protect("ROLE")]`), each a verified
/// gate. Recognised only through the resolved import, so an in-crate `protect` proves nothing.
pub(super) fn attribute_guards(index: &HandlerIndex, context: &ModuleKey, attributes: &[syn::Attribute], file: &Path, handler: &str) -> Vec<AuthEvidence> {
    let mut evidence = Vec::new();
    for attribute in attributes {
        let resolved = security::external_path(index, context, attribute.path(), 0);
        if !resolved.as_deref().is_some_and(|p| PROTECT_MACROS.contains(&p)) {
            continue;
        }
        let Some(values) = protect_authorities(attribute) else { continue };
        let roles = values.iter().any(|v| v.to_lowercase().contains("role"));
        evidence.push(AuthEvidence {
            kind: if roles { AuthEvidenceKind::RoleCheck } else { AuthEvidenceKind::PermissionCheck },
            mechanism: "AttributeGuard".into(),
            symbol: Some(values.join(", ")),
            file: file.to_path_buf(),
            line: attribute.span().start().line,
            handler: Some(handler.to_string()),
            strength: AuthStrength::Strong,
        });
    }
    evidence
}

fn build_routes(index: &HandlerIndex, handler: &Handler, attr: &AttrRoute, prefix: &str, application: &str) -> Vec<Route> {
    let mut authorization = handler.evidence.clone();
    authorization.extend(attribute_guards(index, &(handler.ctx.crate_key.clone(), handler.ctx.module.clone()), handler.attrs, &handler.file, &handler.name));
    attr.methods
        .iter()
        .map(|method| Route {
            application: Some(application.to_string()),
            method: method.clone(),
            path: join_paths(prefix, &attr.path),
            scope_prefix: join_paths("", prefix),
            handler: Some(handler.name.clone()),
            handler_path: Some(handler.name.clone()),
            handler_resolution: Some(handler.resolution.clone()),
            authorization: authorization.clone(),
            line: attr.line,
            file: handler.file.clone(),
        })
        .collect()
}
