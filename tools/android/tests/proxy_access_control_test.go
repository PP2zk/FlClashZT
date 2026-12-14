package tunnel

import (
	"testing"

	"github.com/metacubex/mihomo/component/process"
	C "github.com/metacubex/mihomo/constant"
	rule "github.com/metacubex/mihomo/rules/common"
)

type accessControlTestProxy struct {
	C.Proxy
	name string
}

func (p accessControlTestProxy) Name() string                     { return p.name }
func (p accessControlTestProxy) Type() C.AdapterType              { return C.Direct }
func (p accessControlTestProxy) SupportUDP() bool                 { return true }
func (p accessControlTestProxy) Unwrap(*C.Metadata, bool) C.Proxy { return nil }

func TestAndroidProxyAccessControl(t *testing.T) {
	oldMode, oldProcessMode := Mode(), FindProcessMode()
	oldProxies, oldProviders := proxies, providers
	oldRules, oldSubRules, oldRuleProviders := rules, subRules, ruleProviders
	t.Cleanup(func() {
		SetMode(oldMode)
		SetFindProcessMode(oldProcessMode)
		UpdateProxies(oldProxies, oldProviders)
		UpdateRules(oldRules, oldSubRules, oldRuleProviders)
	})

	UpdateProxies(map[string]C.Proxy{
		"DIRECT":     accessControlTestProxy{name: "DIRECT"},
		"RULE_PROXY": accessControlTestProxy{name: "RULE_PROXY"},
		"GLOBAL":     accessControlTestProxy{name: "GLOBAL"},
	}, nil)
	UpdateRules([]C.Rule{rule.NewMatch("RULE_PROXY")}, nil, nil)
	SetFindProcessMode(process.FindProcessOff)

	for _, tc := range []struct {
		name string
		mode TunnelMode
		want string
	}{
		{"rule", Rule, "RULE_PROXY"},
		{"global", Global, "GLOBAL"},
		{"direct", Direct, "DIRECT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetMode(tc.mode)
			for _, protocol := range []C.NetWork{C.TCP, C.UDP} {
				metadata := &C.Metadata{NetWork: protocol, Type: C.TUN}
				proxy, _, err := resolveMetadata(metadata)
				if err != nil {
					t.Fatal(err)
				}
				if proxy == nil || proxy.Name() != tc.want {
					t.Fatalf("normal %v resolved proxy %v, want %s", protocol, proxy, tc.want)
				}
			}
		})
	}
}
