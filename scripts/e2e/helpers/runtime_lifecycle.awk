# Cargo writes libtest results to stdout. RCH can relay them on stderr.
# Count across the two captures so duplicate or prefixed lines cannot pass.
$0 == ("test " name " ... ok") { hits++ }
END { print hits + 0 }
