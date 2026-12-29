package main

import (
	"log"
	"slices"

	_ "github.com/ardikabs/views"
	_ "github.com/coredns/coredns/core/plugin"

	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/coremain"
)

func init() {
	directives := slices.Clone(dnsserver.Directives)

	// Place "views" directly after "loadbalance" (so loadbalance can shuffle
	// multi-RR view answers) and before authoritative backends like "hosts" and "file".
	idx := slices.Index(directives, "loadbalance")
	if idx >= 0 {
		directives = slices.Insert(directives, idx+1, "views")
	} else {
		directives = append(directives, "views")
	}

	if err := dnsserver.SetDirectives(directives); err != nil {
		log.Fatalf("register views directive: %v", err)
	}
}

func main() {
	coremain.Run()
}
