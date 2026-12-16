// Copyright 2026 The OPA Authors.  All rights reserved.
// Use of this source code is governed by an Apache2
// license that can be found in the LICENSE file.

package copypropagation

import (
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
)

// A variable bound to an 'unknown' ref is only known to be defined by the binding
// itself. If the binding is removed and the ref is plugged into a negation, the
// result succeeds where the original query did not (the ref being undefined).
func TestApplyBindingUsedUnderNegation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		note     string
		query    string
		livevars []string
		want     string
	}{
		{
			note:  "negation only: binding is retained",
			query: `role = input.role; not role = "guest"`,
			want:  `not input.role = "guest"; _ = input.role`,
		},
		{
			note:  "multiple negations: binding is retained once",
			query: `role = input.role; not role = "guest"; not role = "admin"`,
			want:  `not input.role = "guest"; not input.role = "admin"; _ = input.role`,
		},
		{
			note:  "alias: binding is retained",
			query: `role = input.role; y = role; not y = "guest"`,
			want:  `not input.role = "guest"; _ = input.role`,
		},
		{
			note:  "negation of call: binding is retained",
			query: `role = input.role; not startswith(role, "g")`,
			want:  `not startswith(input.role, "g"); _ = input.role`,
		},
		{
			note:  "only used by a call, which is used under negation: call is kept as a variable, ref binding is redundant",
			query: `role = input.role; z = lower(role); not z = "guest"`,
			want:  `not z = "guest"; z = lower(input.role)`,
		},
		{
			note:  "call used positively and under negation: evaluated once",
			query: `role = input.role; z = lower(role); z != "a"; not z = "guest"`,
			want:  `neq(z, "a"); not z = "guest"; z = lower(input.role)`,
		},
		{
			note:  "call used twice positively, no negation: inlined",
			query: `role = input.role; z = lower(role); z != "a"; z != "b"`,
			want:  `neq(lower(input.role), "a"); neq(lower(input.role), "b")`,
		},
		{
			note:  "two calls only used under negation",
			query: `role = input.role; z = lower(role); w = upper(role); not z = w`,
			want:  `not z = w; z = lower(input.role); w = upper(input.role)`,
		},
		{
			note:  "used positively after the negation: no extra binding",
			query: `role = input.role; not role = "guest"; role != "admin"`,
			want:  `not input.role = "guest"; input.role != "admin"`,
		},
		{
			note:  "used positively before the negation: no extra binding",
			query: `role = input.role; role != "admin"; not role = "guest"`,
			want:  `input.role != "admin"; not input.role = "guest"`,
		},
		{
			note:     "live var: query is unchanged, no duplicate binding",
			query:    `role = input.role; not role = "guest"`,
			livevars: []string{"role"},
			want:     `role = input.role; not role = "guest"`,
		},
		{
			note:  "constant: propagated, no binding",
			query: `g = "guest"; not input.role = g`,
			want:  `not input.role = "guest"`,
		},
		{
			note:  "no binding: negated unknown ref",
			query: `not input.role = "guest"`,
			want:  `not input.role = "guest"`,
		},
		{
			note:  "used in non-negated expression only: propagated, no binding",
			query: `role = input.role; role = "guest"`,
			want:  `"guest" = input.role`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.note, func(t *testing.T) {
			t.Parallel()

			got := apply(t, tc.query, tc.livevars, ast.ParserOptions{})
			want := ast.MustParseBody(tc.want)
			if got.String() != want.String() {
				t.Errorf("expected:\n%v\ngot:\n%v", want, got)
			}
		})
	}
}

// With the v2 'not' semantics, the body of a 'not' is part of the negation: if
// a value bound inside the body is undefined, the body fails, and the 'not'
// succeeds, in the query as well as in the result. Bindings made inside the
// body must therefore not be retained.
func TestApplyBindingInNotBody(t *testing.T) {
	t.Parallel()

	tests := []struct {
		note  string
		query string
		want  string
	}{
		{
			note:  "inner binding: propagated, no extra expression",
			query: `not { x = input.x; x > 0 }`,
			want:  `not { input.x > 0 }`,
		},
		{
			note:  "inner binding used by several expressions: propagated, no extra expression",
			query: `not { x = input.x; x > 0; x < 10 }`,
			want:  `not { input.x > 0; input.x < 10 }`,
		},
		{
			note:  "inner binding of call output: propagated, no extra expression",
			query: `not { x = input.x; lower(x, y); y = "guest" }`,
			want:  `not { lower(input.x, "guest") }`,
		},
		{
			note:  "outer binding used in body: retained",
			query: `y = input.y; not { x = input.x; x = y }`,
			want:  `not { input.x = input.y }; _ = input.y`,
		},
		{
			note:  "outer binding used in body, also used positively: no extra binding",
			query: `y = input.y; not { x = input.x; x = y }; y != "a"`,
			want:  `not { input.x = input.y }; input.y != "a"`,
		},
		{
			note:  "inner binding only used under an inner negation: check retained inside the body",
			query: `not { x = input.x; not x = 1 }`,
			want:  `not { not input.x = 1; _ = input.x }`,
		},
		{
			note:  "triple nested negation of an outer binding: retained",
			query: `y = input.y; not { not { not y = 1 } }`,
			want:  `not { not { not input.y = 1 } }; _ = input.y`,
		},
		{
			note:  "outer binding used under a negation and under a nested negation: retained once",
			query: `y = input.y; not y = "a"; not { not y = "b" }`,
			want:  `not input.y = "a"; not { not input.y = "b" }; _ = input.y`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.note, func(t *testing.T) {
			t.Parallel()

			got := apply(t, tc.query, nil, ast.ParserOptions{FutureKeywords: []string{"not"}})
			want := ast.MustParseBodyWithOpts(tc.want, ast.ParserOptions{FutureKeywords: []string{"not"}})
			if got.String() != want.String() {
				t.Errorf("expected:\n%v\ngot:\n%v", want, got)
			}
		})
	}
}

// A var of the outer scope used in a not body nested in another not body, must
// be treated as live there too: it can't be replaced by the constant it is
// compared to, which would make the comparison trivially true.
func TestApplyOuterVarInNestedNotBody(t *testing.T) {
	t.Parallel()

	tests := []struct {
		note     string
		query    string
		livevars []string
		want     string
	}{
		{
			note:     "live var, nested not body",
			query:    `not { not z = "g" }`,
			livevars: []string{"z"},
			want:     `not { not z = "g" }`,
		},
		{
			note:     "live var, triple nested not body",
			query:    `not { not { not z = "g" } }`,
			livevars: []string{"z"},
			want:     `not { not { not z = "g" } }`,
		},
		{
			note:  "call binding, nested not body",
			query: `z = lower(input.role); not { not z = "g" }`,
			want:  `not { not z = "g" }; z = lower(input.role)`,
		},
		{
			note:  "call binding, nested not body, with a comprehension",
			query: `z = lower(input.role); not { not count([1 | z = "g"], 1) }`,
			want:  `not { not count([1 | z = "g"], 1) }; z = lower(input.role)`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.note, func(t *testing.T) {
			t.Parallel()

			popts := ast.ParserOptions{FutureKeywords: []string{"not"}}
			got := apply(t, tc.query, tc.livevars, popts)
			want := ast.MustParseBodyWithOpts(tc.want, popts)
			if got.String() != want.String() {
				t.Errorf("expected:\n%v\ngot:\n%v", want, got)
			}
		})
	}
}

// A with modifier replaces its target for the expression it is on. A value read
// before that expression must not be plugged into it if the modifier could give
// it another value there: it would then be read under the modifier.
func TestApplyBindingUsedUnderWith(t *testing.T) {
	t.Parallel()

	tests := []struct {
		note  string
		query string
		want  string
	}{
		{
			note:  "ref is the target: kept as a variable",
			query: `role = input.role; role = "g" with input.role as "x"`,
			want:  `role = "g" with input.role as "x"; role = input.role`,
		},
		{
			note:  "ref below the target: kept as a variable",
			query: `role = input.role; role = "g" with input as {"role": "x"}`,
			want:  `role = "g" with input as {"role": "x"}; role = input.role`,
		},
		{
			note:  "ref above the target: kept as a variable",
			query: `user = input.user; user.role = "g" with input.user.role as "x"`,
			want:  `user.role = "g" with input.user.role as "x"; user = input.user`,
		},
		{
			note:  "ref with a variable where the target differs: kept as a variable",
			query: `role = input.users[i].role; role = "g" with input.users[0].role as "x"`,
			want:  `role = "g" with input.users[0].role as "x"; role = input.users[i].role`,
		},
		{
			note:  "negation: kept as a variable",
			query: `role = input.role; not role = "g" with input.role as "g"`,
			want:  `not role = "g" with input.role as "g"; role = input.role`,
		},
		{
			note:  "comprehension: kept as a variable",
			query: `role = input.role; count([1 | role = "g" with input.role as "x"], 1)`,
			want:  `count([1 | role = "g" with input.role as "x"], 1); role = input.role`,
		},
		{
			note:  "also used without the modifier: plugged there only",
			query: `role = input.role; role != "a"; role = "g" with input.role as "x"`,
			want:  `input.role != "a"; role = "g" with input.role as "x"; role = input.role`,
		},
		{
			note:  "ref into data: may be a virtual document, kept as a variable",
			query: `x = data.foo; x = "g" with input.k as 1`,
			want:  `x = "g" with input.k as 1; x = data.foo`,
		},
		{
			note:  "ref into data inside a ref into input: kept as a variable",
			query: `x = input.a[data.i][input.j]; x = "g" with input.k as 1`,
			want:  `x = "g" with input.k as 1; x = input.a[data.i][input.j]`,
		},
		{
			note:  "call: kept as a variable",
			query: `z = lower(input.role); z = "g" with input.k as 1`,
			want:  `z = "g" with input.k as 1; z = lower(input.role)`,
		},
		{
			note:  "ref the target doesn't cover: plugged",
			query: `role = input.role; role = "g" with input.k as 1`,
			want:  `input.role = "g" with input.k as 1`,
		},
		{
			note:  "ref into input, target in data: plugged",
			query: `role = input.role; role = "g" with data.foo as 1`,
			want:  `input.role = "g" with data.foo as 1`,
		},
		{
			note:  "value of the modifier: read outside of it, plugged",
			query: `x = input.x; data.foo = 1 with input as x`,
			want:  `data.foo = 1 with input as input.x`,
		},
		{
			note:  "ref with a ref as key where the target differs: kept as a variable",
			query: `x = input[input.k]; x = 5 with input.q as 1`,
			want:  `x = 5 with input.q as 1; x = input[input.k]`,
		},
		{
			note:  "ref with a number where the target has a string: kept as a variable",
			query: `x = input.a[0]; x = 10 with input.a.b as 1`,
			want:  `x = 10 with input.a.b as 1; x = input.a[0]`,
		},
		{
			note:  "target with a number, which raises an error if it is not an index: kept as a variable",
			query: `x = input.b; x = 10 with input.a[0] as 10`,
			want:  `x = 10 with input.a[0] as 10; x = input.b`,
		},
		{
			note:  "bound after the modifier: binding kept",
			query: `x = input.foo with input.role as "x"; x = input.role`,
			want:  `x = input.foo with input.role as "x"; x = input.role`,
		},
		{
			note:  "ref is only the target: binding kept",
			query: `_ = input.role; data.test.g with input.role as "x"`,
			want:  `data.test.g with input.role as "x"; _ = input.role`,
		},
		{
			note:  "ref is read under the modifier that replaces it: binding kept",
			query: `_ = input.role; input.role = "x" with input.role as "x"`,
			want:  `input.role = "x" with input.role as "x"; _ = input.role`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.note, func(t *testing.T) {
			t.Parallel()

			got := apply(t, tc.query, nil, ast.ParserOptions{})
			want := ast.MustParseBody(tc.want)
			if got.String() != want.String() {
				t.Errorf("expected:\n%v\ngot:\n%v", want, got)
			}
		})
	}
}

func apply(t *testing.T, query string, livevars []string, popts ast.ParserOptions) ast.Body {
	t.Helper()

	compiler := ast.NewCompiler()
	live := ast.NewVarSet()
	for _, v := range livevars {
		live.Add(ast.Var(v))
	}

	return New(live).
		WithCompiler(compiler).
		Apply(ast.MustParseBodyWithOpts(query, popts))
}
