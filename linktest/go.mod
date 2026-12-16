module github.com/trilitech/gobls48/linktest

go 1.26.0

require (
	github.com/trilitech/gobls48 v0.0.0
	github.com/trilitech/goblst v0.0.0
)

// Local checkouts; scripts/linktest.sh (make linktest GOBLST=<dir>) rewrites
// these replaces for its own runs.
replace github.com/trilitech/gobls48 => ../

replace github.com/trilitech/goblst => ../../goblst
