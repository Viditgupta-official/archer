//! Axum route extraction. A router is a value built by a method chain, so routes are found by
//! evaluating chains rooted at `Router::new()` rather than by visiting registration calls:
//!
//! * `.route(path, get(h).post(h2))` registers one route per method.
//! * `.nest(prefix, router)` prefixes every route of `router`, and `.merge(router)` unions them.
//!   `router` may be an inline chain, a local variable, or a call of a function that returns one
//!   (followed across files through the handler index).
//! * `.layer(l)` and `.route_layer(l)` wrap only the routes registered *before* the call, unlike
//!   Actix `wrap`, which covers a whole scope. A layer's evidence is attached accordingly.
//!
//! Poem builds routers the same way (`Route::new().at(path, get(h)).nest(prefix, r).with(m)`), so
//! the evaluator is shared and a `Dialect` maps each framework's method names onto these three
//! operations: register a route, nest a router, wrap what was registered so far.
//!
//! Output is the same `Route` model the Actix visitor produces, so assessment, peer grouping and
//! drift detection need no changes. Anything not understood is reported as a diagnostic and never
//! as a public route.
use super::*;

#[derive(Clone, Copy, PartialEq)]
enum Dialect {
    Axum,
    Poem,
}

impl Dialect {
    fn name(self) -> &'static str {
        match self {
            Self::Axum => "axum",
            Self::Poem => "poem",
        }
    }

    fn mentions(self, ident: &str) -> bool {
        match self {
            Self::Axum => ident == "axum",
            Self::Poem => ident == "poem" || ident.starts_with("poem_"),
        }
    }

    fn router(self) -> &'static str {
        match self {
            Self::Axum => "Router",
            Self::Poem => "Route",
        }
    }
}

#[derive(Clone)]
struct Ctx {
    file: PathBuf,
    crate_key: PathBuf,
    module: Vec<String>,
    /// Functions declared inside the body being evaluated (`fn main() { #[handler] fn hello() .. }`),
    /// which the handler index does not contain.
    locals: std::rc::Rc<HashMap<String, ItemFn>>,
}

#[derive(Clone)]
struct Draft {
    method: String,
    path: String,
    scope_prefix: String,
    target: Option<HandlerTarget>,
    line: usize,
    layers: Vec<AuthEvidence>,
    ctx: Ctx,
}

pub(super) struct Extracted {
    pub routes: Vec<Route>,
    pub diagnostics: Vec<registration::Diagnostic>,
}

const METHOD_FNS: [&str; 9] = ["get", "post", "put", "patch", "delete", "head", "options", "trace", "connect"];
/// Poem methods that configure an endpoint without registering routes. None of them can reject a
/// request: `before` and `after` only rewrite a request or response.
const POEM_PASS_THROUGH: [&str; 11] = [
    "data", "before", "after", "map_to_response", "on_request", "on_response", "catch_error", "catch_all_error",
    "inspect_error", "inspect_all_error", "into_endpoint",
];
const PASS_THROUGH: [&str; 8] = [
    "with_state", "fallback", "fallback_service", "method_not_allowed_fallback", "reset_fallback", "into_make_service",
    "into_make_service_with_connect_info", "into_service",
];

/// Bindings of the function being evaluated. Each binding has an id so that a shadowing `let app =
/// app.route(..)` marks the earlier `app` as consumed without marking itself.
#[derive(Default)]
struct Bound {
    drafts: HashMap<String, (usize, Vec<Draft>)>,
    used: HashSet<usize>,
    next: usize,
}

struct Extractor<'a> {
    dialect: Dialect,
    index: &'a HandlerIndex,
    diagnostics: Vec<registration::Diagnostic>,
    stack: Vec<String>,
    /// Functions whose router was evaluated at a call site (`let app = app();`, `.nest(.., api())`).
    /// Their routes belong to the caller's application and are not reported again standalone.
    followed: HashSet<String>,
}

pub(super) fn extract(files: &[(ModuleKey, PathBuf, syn::File)], index: &HandlerIndex) -> Extracted {
    extract_for(files, index, Dialect::Axum)
}

pub(super) fn extract_poem(files: &[(ModuleKey, PathBuf, syn::File)], index: &HandlerIndex) -> Extracted {
    extract_for(files, index, Dialect::Poem)
}

fn extract_for(files: &[(ModuleKey, PathBuf, syn::File)], index: &HandlerIndex, dialect: Dialect) -> Extracted {
    fn mentions(token: proc_macro2::TokenTree, dialect: Dialect) -> bool {
        match token {
            proc_macro2::TokenTree::Ident(ident) => dialect.mentions(&ident.to_string()),
            proc_macro2::TokenTree::Group(group) => group.stream().into_iter().any(|t| mentions(t, dialect)),
            _ => false,
        }
    }
    let axum_files: HashSet<&Path> = files
        .iter()
        .filter(|(_, _, syntax)| syntax.to_token_stream().into_iter().any(|t| mentions(t, dialect)))
        .map(|(_, path, _)| path.as_path())
        .collect();
    let mut extractor = Extractor { dialect, index, diagnostics: Vec::new(), stack: Vec::new(), followed: HashSet::new() };
    let definitions: Vec<&HandlerDefinition> = index
        .definitions
        .iter()
        .filter(|d| d.owner.is_none() && d.implemented_trait.is_none() && axum_files.contains(d.file.as_path()))
        .collect();

    // A function nested or merged into another router is evaluated there, with its prefix, and
    // must not also be reported as a router of its own.
    let mut consumed = HashSet::new();
    for definition in &definitions {
        extractor.collect_consumed(definition, &mut consumed);
    }

    // Evaluate every function first so that call sites can claim the routers they follow.
    let mut computed = Vec::new();
    for definition in definitions {
        if consumed.contains(&identity(definition)) {
            continue;
        }
        computed.push((definition, extractor.roots(definition, true)));
    }
    let mut routes = Vec::new();
    for (definition, groups) in computed {
        if extractor.followed.contains(&identity(definition)) {
            continue;
        }
        for (ordinal, drafts) in groups.into_iter().enumerate() {
            let application = format!("{}:{}:{}:{ordinal}", dialect.name(), definition.file.display(), definition.name);
            for draft in drafts {
                routes.push(extractor.route(draft, &application));
            }
        }
    }
    Extracted { routes, diagnostics: extractor.diagnostics }
}

/// A file written against Axum alone. The Actix visitor matches any `.route("/x", ..)` call by name,
/// so running it on such a file would add bogus unsupported routes beside the real ones.
pub(super) fn is_axum_only(syntax: &syn::File) -> bool {
    fn scan(token: proc_macro2::TokenTree, axum: &mut bool, actix: &mut bool) {
        match token {
            proc_macro2::TokenTree::Ident(ident) => {
                let name = ident.to_string();
                *axum |= name == "axum";
                *actix |= name.starts_with("actix");
            }
            proc_macro2::TokenTree::Group(group) => group.stream().into_iter().for_each(|t| scan(t, axum, actix)),
            _ => {}
        }
    }
    let (mut axum, mut actix) = (false, false);
    syntax.to_token_stream().into_iter().for_each(|t| scan(t, &mut axum, &mut actix));
    axum && !actix
}

fn identity(definition: &HandlerDefinition) -> String {
    format!("{}:{}:{}", definition.file.display(), definition.name, definition.function.sig.ident.span().start().line)
}

fn context(definition: &HandlerDefinition) -> Ctx {
    struct Locals(HashMap<String, ItemFn>);
    impl<'ast> Visit<'ast> for Locals {
        fn visit_item_fn(&mut self, node: &'ast ItemFn) {
            self.0.insert(node.sig.ident.to_string(), node.clone());
        }
    }
    let mut locals = Locals(HashMap::new());
    locals.visit_block(&definition.function.block);
    Ctx {
        file: definition.file.clone(),
        crate_key: definition.crate_key.clone(),
        module: definition.module.clone(),
        locals: std::rc::Rc::new(locals.0),
    }
}

fn string_literal(expr: &Expr) -> Option<(String, usize)> {
    match expr {
        Expr::Lit(ExprLit { lit: Lit::Str(value), .. }) => Some((value.value(), value.span().start().line)),
        Expr::Paren(inner) => string_literal(&inner.expr),
        _ => None,
    }
}

/// Axum writes dynamic segments as `:id` (0.7) or `{id}` (0.8) and wildcards as `*rest`; the rest of
/// the engine compares `{id}` shapes.
fn normalize_path(path: &str) -> String {
    path.split('/')
        .map(|segment| match segment.strip_prefix(':').or_else(|| segment.strip_prefix('*')) {
            Some(name) if !name.is_empty() => format!("{{{name}}}"),
            _ => segment.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Splits a layer argument into the layers it stands for: tuples of layers, and `ServiceBuilder`
/// chains whose `.layer(..)`/`.option_layer(..)`/`.map_request(..)`-style calls each add one.
/// Tower combinators that only limit, time out or shed load add none.
fn flatten_layers(expr: &Expr) -> Vec<&Expr> {
    match expr {
        Expr::Paren(inner) => flatten_layers(&inner.expr),
        Expr::Tuple(tuple) => tuple.elems.iter().flat_map(flatten_layers).collect(),
        Expr::MethodCall(_) => {
            let mut chain = Vec::new();
            let mut current = expr;
            while let Expr::MethodCall(call) = current {
                chain.push(call);
                current = &call.receiver;
            }
            let is_builder = callee_path(current).is_some_and(|p| p.segments.iter().rev().nth(1).is_some_and(|s| s.ident == "ServiceBuilder"));
            if !is_builder {
                return vec![expr];
            }
            let mut layers = Vec::new();
            for call in chain.into_iter().rev() {
                match call.method.to_string().as_str() {
                    "layer" | "option_layer" | "map_request" | "map_response" | "map_result" | "then" | "and_then" | "map_err" | "filter" | "filter_async" => {
                        layers.extend(call.args.iter().flat_map(flatten_layers));
                    }
                    _ => {}
                }
            }
            layers
        }
        _ => vec![expr],
    }
}

fn callee_path(expr: &Expr) -> Option<&syn::Path> {
    match expr {
        Expr::Call(call) => match &*call.func {
            Expr::Path(path) if path.qself.is_none() => Some(&path.path),
            _ => None,
        },
        Expr::Paren(inner) => callee_path(&inner.expr),
        _ => None,
    }
}

fn is_router_root(expr: &Expr, dialect: Dialect) -> bool {
    callee_path(expr).is_some_and(|path| {
        let names: Vec<_> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        let mut roots = vec![dialect.router().to_string()];
        if dialect == Dialect::Poem {
            roots.push("RouteScheme".to_string());
        }
        roots.iter().any(|root| names.ends_with(&[root.clone(), "new".to_string()]) || names.ends_with(&[root.clone(), "default".to_string()]))
    })
}

/// The handler a method router names, with any `.layer(..)` wrappers around it
/// (`get(kv_get.layer(CompressionLayer::new()))`), which wrap that handler's route only.
fn peel_handler(expr: &Expr, dialect: Dialect) -> (HandlerTarget, Vec<&Expr>) {
    let mut layers = Vec::new();
    let mut current = expr;
    loop {
        match current {
            Expr::Paren(inner) => current = &inner.expr,
            Expr::MethodCall(call) if call.method == wrapper_method(dialect) => {
                layers.extend(call.args.first());
                current = &call.receiver;
            }
            Expr::MethodCall(call) if call.method == "with_state" || call.method == "into_service" => current = &call.receiver,
            Expr::Path(path) if path.qself.is_none() => {
                return (
                    HandlerTarget::Path {
                        segments: path.path.segments.iter().map(|s| s.ident.to_string()).collect(),
                        leading_colon: path.path.leading_colon.is_some(),
                    },
                    layers,
                );
            }
            _ => return (HandlerTarget::Other, layers),
        }
    }
}

/// `MethodFilter::GET` and similar; anything else (a combined filter) is not one method.
/// The method that wraps one handler or method router in a middleware.
fn wrapper_method(dialect: Dialect) -> &'static str {
    match dialect {
        Dialect::Axum => "layer",
        Dialect::Poem => "with",
    }
}

fn filter_method(expr: &Expr) -> String {
    match expr {
        Expr::Path(path) => path.path.segments.last().map_or("ANY".into(), |s| s.ident.to_string().to_uppercase()),
        _ => "ANY".into(),
    }
}

fn resolve_function<'i>(index: &'i HandlerIndex, ctx: &Ctx, path: &syn::Path) -> Option<&'i HandlerDefinition> {
    let target = HandlerTarget::Path {
        segments: path.segments.iter().map(|s| s.ident.to_string()).collect(),
        leading_colon: path.leading_colon.is_some(),
    };
    index.resolve_handler(&ctx.crate_key, &ctx.module, &target).0
}

impl Extractor<'_> {
    fn diagnostic(&mut self, ctx: &Ctx, line: usize, code: &str, message: &str) {
        self.diagnostics.push(registration::Diagnostic {
            code: code.into(),
            file: ctx.file.clone(),
            line,
            message: message.into(),
        });
    }

    fn collect_consumed(&self, definition: &HandlerDefinition, consumed: &mut HashSet<String>) {
        struct Nests<'a, 'b> {
            extractor: &'a Extractor<'b>,
            ctx: Ctx,
            consumed: &'a mut HashSet<String>,
        }
        impl<'ast> Visit<'ast> for Nests<'_, '_> {
            fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
                let router = match node.method.to_string().as_str() {
                    "nest" | "nest_no_strip" => node.args.iter().nth(1),
                    "merge" => node.args.first(),
                    _ => None,
                };
                if let Some(path) = router.and_then(callee_path) {
                    if let Some(target) = resolve_function(self.extractor.index, &self.ctx, path) {
                        self.consumed.insert(identity(target));
                    }
                }
                visit::visit_expr_method_call(self, node);
            }
        }
        let mut nests = Nests { extractor: self, ctx: context(definition), consumed };
        nests.visit_block(&definition.function.block);
    }

    /// Routers a function builds that nothing else consumes: its returned value and any bound router
    /// that is never nested, merged or extended. With `deep`, routers built inside nested blocks
    /// (`async { .. }`, closures, inner scopes) are found too; following a call into a function wants
    /// only the router that function returns.
    fn roots(&mut self, definition: &HandlerDefinition, deep: bool) -> Vec<Vec<Draft>> {
        let ctx = context(definition);
        let key = identity(definition);
        if self.stack.contains(&key) {
            return Vec::new();
        }
        self.stack.push(key);
        let mut roots = self.block_roots(&definition.function.block, &ctx);
        if deep {
            struct Blocks<'a>(Vec<&'a Block>);
            impl<'ast> Visit<'ast> for Blocks<'ast> {
                fn visit_block(&mut self, block: &'ast Block) {
                    self.0.push(block);
                    visit::visit_block(self, block);
                }
                fn visit_item_fn(&mut self, _: &'ast ItemFn) {}
            }
            let mut blocks = Blocks(Vec::new());
            for stmt in &definition.function.block.stmts {
                blocks.visit_stmt(stmt);
            }
            for block in blocks.0 {
                roots.extend(self.block_roots(block, &ctx));
            }
        }
        self.stack.pop();
        roots
    }

    fn block_roots(&mut self, block: &Block, ctx: &Ctx) -> Vec<Vec<Draft>> {
        let ctx = ctx.clone();
        let mut bound = Bound::default();
        let mut order: Vec<(String, usize)> = Vec::new();
        let mut roots = Vec::new();
        let mut handled: HashSet<usize> = HashSet::new();
        for (position, stmt) in block.stmts.iter().enumerate() {
            match stmt {
                Stmt::Local(local) => {
                    let Some(init) = &local.init else { continue };
                    let name = match &local.pat {
                        Pat::Ident(p) => Some(p.ident.to_string()),
                        Pat::Type(t) => match &*t.pat {
                            Pat::Ident(p) => Some(p.ident.to_string()),
                            _ => None,
                        },
                        _ => None,
                    };
                    let Some(name) = name else { continue };
                    match self.eval(&init.expr, &ctx, &mut bound, 0) {
                        Some(drafts) => {
                            handled.insert(position);
                            bound.next += 1;
                            let id = bound.next;
                            bound.drafts.insert(name.clone(), (id, drafts));
                            order.push((name, id));
                        }
                        None => {
                            bound.drafts.remove(&name);
                        }
                    }
                }
                Stmt::Expr(Expr::Assign(assign), _) => {
                    let Expr::Path(left) = &*assign.left else { continue };
                    let Some(name) = left.path.get_ident().map(|i| i.to_string()) else { continue };
                    if let Some(drafts) = self.eval(&assign.right, &ctx, &mut bound, 0) {
                        handled.insert(position);
                        bound.next += 1;
                        let id = bound.next;
                        bound.drafts.insert(name.clone(), (id, drafts));
                        order.push((name, id));
                    }
                }
                Stmt::Expr(tail, None) => {
                    if let Some(drafts) = self.eval(tail, &ctx, &mut bound, 0) {
                        handled.insert(position);
                        roots.push(drafts);
                    }
                }
                _ => {}
            }
        }
        // A router built right where it is used (`Server::new(..).run(Route::new()....)`) is a root
        // too; variables passed the same way are claimed by `eval`, which also marks them used.
        struct Inline<'e, 'a, 'b> {
            extractor: &'e mut Extractor<'a>,
            ctx: &'e Ctx,
            bound: &'e mut Bound,
            roots: &'e mut Vec<Vec<Draft>>,
            _marker: std::marker::PhantomData<&'b ()>,
        }
        impl<'ast> Visit<'ast> for Inline<'_, '_, '_> {
            fn visit_block(&mut self, _: &'ast Block) {}
            fn visit_expr_closure(&mut self, _: &'ast ExprClosure) {}
            fn visit_expr_async(&mut self, _: &'ast syn::ExprAsync) {}
            fn visit_expr_call(&mut self, node: &'ast ExprCall) {
                self.visit_expr(&node.func);
                for arg in &node.args {
                    self.argument(arg);
                }
            }
            fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
                self.visit_expr(&node.receiver);
                for arg in &node.args {
                    self.argument(arg);
                }
            }
        }
        impl<'ast> Inline<'_, '_, '_> {
            fn argument(&mut self, arg: &'ast Expr) {
                match self.extractor.eval(arg, self.ctx, self.bound, 0) {
                    Some(drafts) => self.roots.push(drafts),
                    None => self.visit_expr(arg),
                }
            }
        }
        for (position, stmt) in block.stmts.iter().enumerate() {
            if handled.contains(&position) {
                continue;
            }
            let expression = match stmt {
                Stmt::Expr(expr, _) => Some(expr),
                Stmt::Local(local) => local.init.as_ref().map(|init| &*init.expr),
                _ => None,
            };
            let Some(expression) = expression else { continue };
            let mut inline = Inline { extractor: self, ctx: &ctx, bound: &mut bound, roots: &mut roots, _marker: std::marker::PhantomData };
            inline.visit_expr(expression);
        }
        for (name, id) in order {
            let current = bound.drafts.get(&name).is_some_and(|(current, _)| *current == id);
            if current && !bound.used.contains(&id) {
                if let Some((_, drafts)) = bound.drafts.remove(&name) {
                    roots.push(drafts);
                }
            }
        }
        roots
    }

    /// Evaluates an expression to the routes of the router it builds, or None if it is not a router
    /// this module can follow.
    fn eval(&mut self, expr: &Expr, ctx: &Ctx, bound: &mut Bound, depth: usize) -> Option<Vec<Draft>> {
        if depth >= 8 {
            return None;
        }
        match expr {
            Expr::Paren(inner) => self.eval(&inner.expr, ctx, bound, depth),
            Expr::Group(inner) => self.eval(&inner.expr, ctx, bound, depth),
            Expr::Path(path) => {
                let name = path.path.get_ident()?.to_string();
                let (id, drafts) = bound.drafts.get(&name)?.clone();
                bound.used.insert(id);
                Some(drafts)
            }
            Expr::Call(_) if is_router_root(expr, self.dialect) => Some(Vec::new()),
            Expr::Call(_) => {
                // A call of a function that returns a router: follow it into its definition.
                let path = callee_path(expr)?;
                let definition = resolve_function(self.index, ctx, path)?;
                let mut routers = self.roots(definition, false);
                if routers.len() != 1 {
                    return None;
                }
                self.followed.insert(identity(definition));
                Some(routers.remove(0))
            }
            Expr::MethodCall(call) => self.eval_chain(call, ctx, bound, depth),
            _ => None,
        }
    }

    fn eval_chain(&mut self, call: &ExprMethodCall, ctx: &Ctx, bound: &mut Bound, depth: usize) -> Option<Vec<Draft>> {
        let name = self.operation(&call.method.to_string())?;
        let mut drafts = self.eval(&call.receiver, ctx, bound, depth)?;
        let line = call.span().start().line;
        match name.as_str() {
            "route" => {
                let mut args = call.args.iter();
                let Some((path, path_line)) = args.next().and_then(string_literal) else {
                    self.diagnostic(ctx, line, "unsupported_registration", "Route path is not a supported string literal");
                    return Some(drafts);
                };
                let Some(handlers) = args.next() else { return Some(drafts) };
                let path = join_paths("", &normalize_path(&path));
                for mut draft in self.method_router(handlers, ctx) {
                    draft.path = path.clone();
                    draft.line = path_line;
                    drafts.push(draft);
                }
            }
            "nest" => {
                let mut args = call.args.iter();
                let prefix = args.next().and_then(string_literal);
                let inner = args.next();
                let (Some((prefix, _)), Some(inner)) = (prefix, inner) else {
                    self.diagnostic(ctx, line, "unsupported_registration", "Nested router prefix or router is not supported");
                    return Some(drafts);
                };
                let prefix = normalize_path(&prefix);
                match self.eval(inner, ctx, bound, depth + 1) {
                    Some(nested) => {
                        for mut draft in nested {
                            draft.path = join_paths(&prefix, &draft.path);
                            draft.scope_prefix = join_paths(&prefix, &draft.scope_prefix);
                            drafts.push(draft);
                        }
                    }
                    None => self.diagnostic(ctx, line, "unsupported_registration", "Nested router could not be resolved; its routes are not reported"),
                }
            }
            "merge" => match call.args.first().and_then(|inner| self.eval(inner, ctx, bound, depth + 1)) {
                Some(merged) => drafts.extend(merged),
                None => self.diagnostic(ctx, line, "unsupported_registration", "Merged router could not be resolved; its routes are not reported"),
            },
            "layer" => {
                if let Some(layer) = call.args.first() {
                    let evidence = self.layer_evidence(layer, ctx, line);
                    for draft in &mut drafts {
                        draft.layers.extend(evidence.iter().cloned());
                    }
                }
            }
            "service" => {
                self.diagnostic(ctx, line, "unsupported_registration", "A mounted tower service is not analyzed; routes inside it are not reported");
            }
            _ => {}
        }
        Some(drafts)
    }

    /// Maps a framework's method name onto the operation it performs, or None when it is not part of
    /// building a router. Everything that only configures the router passes through unchanged.
    fn operation(&self, method: &str) -> Option<String> {
        let operation = match (self.dialect, method) {
            (Dialect::Axum, "route") | (Dialect::Poem, "at") => "route",
            (_, "nest") | (Dialect::Poem, "nest_no_strip") => "nest",
            (Dialect::Axum, "merge") | (Dialect::Poem, "https" | "http") => "merge",
            (Dialect::Axum, "layer" | "route_layer") | (Dialect::Poem, "with" | "around") => "layer",
            (Dialect::Axum, "nest_service" | "route_service") => "service",
            (Dialect::Axum, other) if PASS_THROUGH.contains(&other) => "pass",
            (Dialect::Poem, other) if POEM_PASS_THROUGH.contains(&other) => "pass",
            _ => return None,
        };
        Some(operation.to_string())
    }

    fn make_draft(&mut self, ctx: &Ctx, method: String, handler: Option<&Expr>) -> Draft {
        let (target, wrappers) = match handler {
            Some(expr) => {
                let (target, wrappers) = peel_handler(expr, self.dialect);
                (Some(target), wrappers)
            }
            None => (None, Vec::new()),
        };
        let mut layers = Vec::new();
        for wrapper in wrappers.into_iter().rev() {
            layers.extend(self.layer_evidence(wrapper, ctx, 0));
        }
        Draft { method, path: String::new(), scope_prefix: String::new(), target, line: 0, layers, ctx: ctx.clone() }
    }

    /// `get(h)`, `get(h).post(h2)`, `any(h)`, `on(MethodFilter::GET, h)`, each optionally followed by
    /// `.layer(..)` which wraps the methods registered so far on this route only.
    fn method_router(&mut self, expr: &Expr, ctx: &Ctx) -> Vec<Draft> {
        let mut chain = Vec::new();
        let mut current = expr;
        loop {
            match current {
                Expr::Paren(inner) => current = &inner.expr,
                Expr::MethodCall(call) => {
                    chain.push(call);
                    current = &call.receiver;
                }
                _ => break,
            }
        }
        chain.reverse();
        let mut drafts = Vec::new();
        match callee_path(current).and_then(|p| p.segments.last().map(|s| s.ident.to_string())) {
            Some(name) if METHOD_FNS.contains(&name.as_str()) => {
                let args = match current {
                    Expr::Call(call) => &call.args,
                    _ => unreachable!("callee_path only matches calls"),
                };
                let made = self.make_draft(ctx, name.to_uppercase(), args.first()); drafts.push(made);
            }
            Some(name) if name == "any" => {
                if let Expr::Call(call) = current {
                    let made = self.make_draft(ctx, "ANY".into(), call.args.first());
                    drafts.push(made);
                }
            }
            Some(name) if name == "on" => {
                if let Expr::Call(call) = current {
                    let made = self.make_draft(ctx, call.args.first().map_or("ANY".into(), filter_method), call.args.iter().nth(1));
                    drafts.push(made);
                }
            }
            Some(name) if name == "new" && self.dialect == Dialect::Poem && callee_path(current).is_some_and(|p| p.segments.iter().rev().nth(1).is_some_and(|s| s.ident == "RouteMethod")) => {}
            _ if self.dialect == Dialect::Poem && matches!(current, Expr::Path(_)) => {
                // `.at("/x", handler)`: a Poem endpoint given directly answers every method.
                let made = self.make_draft(ctx, "ANY".into(), Some(current));
                drafts.push(made);
            }
            _ => {
                let made = self.make_draft(ctx, "ANY".into(), None);
                drafts.push(made);
                self.diagnostic(ctx, 0, "unsupported_registration", "Route has no supported handler target; security enforcement is unknown");
            }
        }
        for call in chain {
            let name = call.method.to_string();
            let line = call.span().start().line;
            if METHOD_FNS.contains(&name.as_str()) {
                let made = self.make_draft(ctx, name.to_uppercase(), call.args.first());
                drafts.push(made);
            } else if name == "any" {
                let made = self.make_draft(ctx, "ANY".into(), call.args.first());
                drafts.push(made);
            } else if name == "on" {
                let made = self.make_draft(ctx, call.args.first().map_or("ANY".into(), filter_method), call.args.iter().nth(1));
                drafts.push(made);
            } else if self.operation(&name).as_deref() == Some("layer") {
                if let Some(layer) = call.args.first() {
                    let evidence = self.layer_evidence(layer, ctx, line);
                    for d in &mut drafts {
                        d.layers.extend(evidence.iter().cloned());
                    }
                }
            }
        }
        drafts
    }

    /// Evidence from one layer argument, reusing the Actix `wrap` classification so that a name is
    /// read the same way in both frameworks. Tuples and `ServiceBuilder` chains are split into their
    /// layers; a library layer that provably rejects callers without credentials is verified
    /// authentication; a layer nothing recognises is unresolved middleware, never a public route.
    fn layer_evidence(&mut self, layer: &Expr, ctx: &Ctx, line: usize) -> Vec<AuthEvidence> {
        let mut evidence = Vec::new();
        for layer in flatten_layers(layer) {
            if self.is_verified_authentication_layer(layer, ctx) {
                evidence.push(AuthEvidence {
                    kind: AuthEvidenceKind::AuthorizationMiddleware,
                    mechanism: "VerifiedAuthenticationLayer".into(),
                    symbol: Some(layer.to_token_stream().to_string()),
                    file: ctx.file.clone(),
                    line: layer.span().start().line,
                    handler: None,
                    strength: AuthStrength::Medium,
                });
                continue;
            }
            let call: ExprMethodCall = syn::parse_quote!(__layers.wrap(#layer));
            let mut found = Vec::new();
            configuration_call_evidence(&call, &ctx.file, None, &mut found);
            let index = self.index;
            found.extend(security::unknown_middleware(&call, &ctx.file, &|e| index.is_nonsecurity_factory(&ctx.crate_key, &ctx.module, e)));
            if found.iter().any(|e| e.mechanism == "UnresolvedMiddleware") {
                self.diagnostic(ctx, line.max(layer.span().start().line), "unresolved_middleware", "Middleware has no security model; absence of recognized evidence does not prove it is non-security");
            }
            evidence.extend(found);
        }
        evidence
    }

    /// `ValidateRequestHeaderLayer::bearer(..)` / `::basic(..)`: the library answers 401 to a request
    /// without the matching credential, so it gates every route it wraps. Recognised only through
    /// the resolved `tower_http` import; `::custom(..)` and in-crate look-alikes are not.
    fn is_verified_authentication_layer(&self, layer: &Expr, ctx: &Ctx) -> bool {
        // An in-crate middleware (or `from_fn(auth)`) that forwards only past an Unauthorized rejection.
        if self.index.is_gating_middleware(&ctx.crate_key, &ctx.module, layer) {
            return true;
        }
        let mut root = layer;
        while let Expr::MethodCall(call) = root {
            root = &call.receiver;
        }
        let Some(path) = callee_path(root) else { return false };
        let segments: Vec<_> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        let [.., constructor] = segments.as_slice() else { return false };
        if segments.len() < 2 || !["bearer", "basic"].contains(&constructor.as_str()) {
            return false;
        }
        let mut type_path = path.clone();
        type_path.segments.pop();
        type_path.segments.pop_punct();
        security::external_path(self.index, &(ctx.crate_key.clone(), ctx.module.clone()), &type_path, 0)
            .is_some_and(|resolved| security::VERIFIED_AUTHENTICATION_LAYERS.contains(&resolved.as_str()))
    }

    fn route(&mut self, draft: Draft, application: &str) -> Route {
        let local = match &draft.target {
            Some(HandlerTarget::Path { segments, .. }) if segments.len() == 1 => draft.ctx.locals.get(&segments[0]).cloned(),
            _ => None,
        };
        let (definition, resolution) = match (&draft.target, &local) {
            (_, Some(_)) => (None, Some(HandlerResolution::Local)),
            (Some(target), None) => {
                let (definition, resolution) = self.index.resolve_handler(&draft.ctx.crate_key, &draft.ctx.module, target);
                (definition, Some(resolution))
            }
            (None, None) => (None, None),
        };
        let handler = draft.target.as_ref().and_then(HandlerTarget::name);
        let mut authorization: Vec<AuthEvidence> = match (&local, definition) {
            (Some(item), _) => {
                let mut evidence = handler_evidence(&draft.ctx.file, item);
                evidence.extend(rocket::attribute_guards(self.index, &(draft.ctx.crate_key.clone(), draft.ctx.module.clone()), &item.attrs, &draft.ctx.file, &item.sig.ident.to_string()));
                evidence
            }
            (None, Some(d)) => d.evidence.clone(),
            (None, None) => Vec::new(),
        };
        if let (None, Some(d)) = (&local, definition) {
            authorization.extend(rocket::attribute_guards(self.index, &(d.crate_key.clone(), d.module.clone()), &d.function.attrs, &d.file, &d.name));
        }
        for mut layer in draft.layers {
            layer.handler = handler.clone();
            if !authorization.contains(&layer) {
                authorization.push(layer);
            }
        }
        if draft.target.is_none() {
            authorization.push(AuthEvidence {
                kind: AuthEvidenceKind::Unknown,
                mechanism: "UnsupportedRegistration".into(),
                symbol: None,
                file: draft.ctx.file.clone(),
                line: draft.line,
                handler: None,
                strength: AuthStrength::Weak,
            });
        }
        Route {
            application: Some(application.to_string()),
            method: draft.method,
            path: draft.path,
            scope_prefix: join_paths("", &draft.scope_prefix),
            handler,
            handler_path: draft.target.as_ref().and_then(HandlerTarget::written),
            handler_resolution: resolution,
            authorization,
            line: draft.line,
            file: draft.ctx.file,
        }
    }
}
