package main

import (
	"log"
	"slices"

	"go.fd.io/govpp/binapi/acl_types"
	"go.fd.io/govpp/binapi/feature"
	"go.fd.io/govpp/binapi/interface_types"
)

// The ACL plugin applies an interface's ACLs to both families. The WAN's outbound ACL is
// there to reflect IPv6; IPv4 only meets "permit any", a full match on every packet for
// nothing (about 200 ns on an A55). VPP's generic feature API takes the plugin's IPv4 output
// node off the interface and leaves IPv6, and everything inbound, as it was.

const (
	outputArc4 = "ip4-output"
	outputACL4 = "acl-plugin-out-ip4-fa"
)

// passesIPv4 says the rules let all IPv4 through without keeping sessions, so that not
// looking at it makes no difference.
func passesIPv4(rules []acl_types.ACLRule) bool {
	any := anyRule(acl_types.ACL_ACTION_API_PERMIT, false)
	for _, rule := range rules {
		if rule.SrcPrefix.Address.Af == any.SrcPrefix.Address.Af {
			return sameRules([]acl_types.ACLRule{rule}, []acl_types.ACLRule{any})
		}
	}
	return false
}

// canSkipIPv4 says whether IPv4 may go out by an interface without its output ACLs. Other
// programs' ACLs need it looked at: outbound ones to filter it, inbound ones because a
// session they reflect is kept alive by what goes out.
func canSkipIPv4(list aclList, outIndex uint32, rules []acl_types.ACLRule, ours func(uint32) bool) bool {
	return len(list.Output) == 1 && list.Output[0] == outIndex && passesIPv4(rules) &&
		!slices.ContainsFunc(list.Input, func(index uint32) bool { return !ours(index) })
}

// setOutputACL4 puts the node on or off the interface. The feature API counts nothing: adding
// one that is there runs it twice, so look first.
func setOutputACL4(v vppAPI, in iface, on bool) error {
	features, err := v.OutputFeatures(in.Name)
	if err != nil {
		return err
	}
	if slices.Contains(features, outputACL4) == on {
		return nil
	}
	if err := v.SetFeature(in.Index, outputArc4, outputACL4, on); err != nil {
		return err
	}
	if on {
		log.Printf("%s: IPv4 goes through the outbound ACLs again", in.Name)
	} else {
		log.Printf("%s: IPv4 skips the outbound ACL, which permits all of it", in.Name)
	}
	return nil
}

func (v *realVPP) SetFeature(sw uint32, arc, name string, on bool) error {
	reply := &feature.FeatureEnableDisableReply{}
	err := v.ch.SendRequest(&feature.FeatureEnableDisable{SwIfIndex: interface_types.InterfaceIndex(sw), Enable: on,
		ArcName: arc, FeatureName: name}).ReceiveReply(reply)
	return checkRetval("接口特性 "+name, reply.Retval, err)
}

func (v *realVPP) OutputFeatures(name string) ([]string, error) {
	out, err := v.CLI("show interface features " + name)
	if err != nil {
		return nil, err
	}
	return arcFeatures(out, outputArc4), nil
}
