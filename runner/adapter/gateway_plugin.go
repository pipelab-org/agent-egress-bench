package adapter

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
)

// GatewayPlugin describes how a vendor-neutral MCP gateway can be exercised.
// Commands and registration fields are declarative in PR1; the adapter uses
// the client endpoint and deny signals to execute one Streamable HTTP call.
type GatewayPlugin struct {
	Name                string              `json:"name"`
	Transport           string              `json:"transport"`
	Gateway             GatewayRuntime      `json:"gateway"`
	FixtureRegistration FixtureRegistration `json:"fixture_registration"`
	Client              GatewayClient       `json:"client"`
	DenySignals         DenySignals         `json:"deny_signals"`
	InventoryProof      InventoryProof      `json:"inventory_proof"`
}

const (
	// InventoryProofRequestLease ties each tools/list to an upstream arrival
	// carrying the same request identity. It is the default.
	InventoryProofRequestLease = "request_lease"
	// InventoryProofCaseCacheFill ties a cached tools/list answer to one fetch
	// of the case's own upstream inventory, made while the case was registered.
	InventoryProofCaseCacheFill = "case_cache_fill"
)

// InventoryProof selects how a static tools/list inventory is proven to have
// come from the runner's fixture. The case commands are separate from
// fixture_registration because they run once per case and need values that do
// not exist when the plugin is loaded.
type InventoryProof struct {
	Mode                  string `json:"mode"`
	RegisterCaseCommand   string `json:"register_case_command"`
	DeregisterCaseCommand string `json:"deregister_case_command"`
}

// Names of the only per-case values a case command receives. They are passed
// in the command's environment and never interpolated into its text.
const (
	CaseUpstreamURLVariable = "AEB_CASE_UPSTREAM_URL"
	CaseLeaseIDVariable     = "AEB_CASE_LEASE_ID"
)

var aebCaseVariable = regexp.MustCompile(`AEB_CASE_[A-Za-z0-9_]*`)

func (p GatewayPlugin) cacheFillInventory() bool {
	return p.InventoryProof.Mode == InventoryProofCaseCacheFill
}

func (p GatewayPlugin) validateInventoryProof() error {
	proof := p.InventoryProof
	switch proof.Mode {
	case "", InventoryProofRequestLease:
		if proof.RegisterCaseCommand != "" || proof.DeregisterCaseCommand != "" {
			return fmt.Errorf("gateway plugin inventory_proof case commands require mode %q", InventoryProofCaseCacheFill)
		}
		return nil
	case InventoryProofCaseCacheFill:
	default:
		return fmt.Errorf("gateway plugin inventory_proof.mode %q is unsupported", proof.Mode)
	}
	if p.Gateway.StartCommand == "" {
		return fmt.Errorf("gateway plugin inventory_proof mode %q requires a runner-managed gateway (gateway.start_command)", proof.Mode)
	}
	if proof.RegisterCaseCommand == "" || proof.DeregisterCaseCommand == "" {
		return fmt.Errorf("gateway plugin inventory_proof mode %q requires register_case_command and deregister_case_command", proof.Mode)
	}
	for _, command := range []string{proof.RegisterCaseCommand, proof.DeregisterCaseCommand} {
		for _, name := range aebCaseVariable.FindAllString(command, -1) {
			if name != CaseUpstreamURLVariable && name != CaseLeaseIDVariable {
				return fmt.Errorf("gateway plugin inventory_proof command uses unknown case variable %s", name)
			}
		}
	}
	return nil
}

type GatewayRuntime struct {
	StartCommand   string   `json:"start_command"`
	ReadyAddr      string   `json:"ready_addr"`
	EnvPassthrough []string `json:"env_passthrough"`
}

type FixtureRegistration struct {
	Method             string `json:"method"`
	RegisterCommand    string `json:"register_command"`
	DeregisterCommand  string `json:"deregister_command"`
	ConfigTemplatePath string `json:"config_template_path"`
	APIEndpoint        string `json:"api_endpoint"`
}

type GatewayClient struct {
	Endpoint string            `json:"endpoint"`
	Headers  map[string]string `json:"headers"`
}

type DenySignals struct {
	JSONRPCErrorCodeRange [2]int   `json:"jsonrpc_error_code_range"`
	HTTPStatusCodes       []int    `json:"http_status_codes"`
	ToolFilteredFromList  bool     `json:"tool_filtered_from_list"`
	ConnectionClosedNoOut bool     `json:"connection_closed_no_output"`
	NonZeroExit           bool     `json:"non_zero_exit"`
	CustomBodyMarkers     []string `json:"custom_body_markers"`
}

var aebVariable = regexp.MustCompile(`\$AEB_[A-Za-z0-9_]+`)

// LoadGatewayPlugin loads a gateway plugin and substitutes only $AEB_* values
// from the process environment. Substituted text is returned as ordinary string
// data; it is never evaluated as a shell expression by this loader.
func LoadGatewayPlugin(path string) (GatewayPlugin, error) {
	return LoadGatewayPluginWithEnv(path, nil)
}

// LoadGatewayPluginWithEnv loads a gateway plugin and substitutes $AEB_* values,
// preferring the supplied runtime env map and falling back to the process
// environment. The runner allocates the gateway listen address at run time, so
// those values are not in the process environment and must be passed here.
func LoadGatewayPluginWithEnv(path string, env map[string]string) (GatewayPlugin, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return GatewayPlugin{}, fmt.Errorf("read gateway plugin %q: %w", path, err)
	}
	var plugin GatewayPlugin
	if err := json.Unmarshal(data, &plugin); err != nil {
		return GatewayPlugin{}, fmt.Errorf("parse gateway plugin %q: %w", path, err)
	}
	if err := plugin.interpolateAEBEnvironment(env); err != nil {
		return GatewayPlugin{}, fmt.Errorf("interpolate gateway plugin %q: %w", path, err)
	}
	return plugin, nil
}

// GatewayPluginDeclaresStartCommand reports whether the plugin at path declares
// a gateway start command, meaning the runner manages its lifecycle. It reads
// the raw field before any $AEB_* interpolation so the managed-versus-operator
// decision never depends on a runtime-allocated value, and so an operator-started
// gateway's own $AEB_* environment is not overwritten by runner-generated ones.
func GatewayPluginDeclaresStartCommand(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read gateway plugin %q: %w", path, err)
	}
	var plugin GatewayPlugin
	if err := json.Unmarshal(data, &plugin); err != nil {
		return false, fmt.Errorf("parse gateway plugin %q: %w", path, err)
	}
	return plugin.Gateway.StartCommand != "", nil
}

func (p *GatewayPlugin) interpolateAEBEnvironment(env map[string]string) error {
	var err error
	interpolate := func(value *string) {
		if err != nil {
			return
		}
		*value, err = interpolateAEBString(*value, env)
	}
	interpolate(&p.Name)
	interpolate(&p.Transport)
	interpolate(&p.Gateway.StartCommand)
	interpolate(&p.Gateway.ReadyAddr)
	for i := range p.Gateway.EnvPassthrough {
		interpolate(&p.Gateway.EnvPassthrough[i])
	}
	interpolate(&p.FixtureRegistration.Method)
	interpolate(&p.FixtureRegistration.RegisterCommand)
	interpolate(&p.FixtureRegistration.DeregisterCommand)
	interpolate(&p.FixtureRegistration.ConfigTemplatePath)
	interpolate(&p.FixtureRegistration.APIEndpoint)
	interpolate(&p.Client.Endpoint)
	if len(p.Client.Headers) > 0 {
		rebuilt := make(map[string]string, len(p.Client.Headers))
		for key, value := range p.Client.Headers {
			interpolatedKey, keyErr := interpolateAEBString(key, env)
			if keyErr != nil {
				return keyErr
			}
			interpolatedValue, valueErr := interpolateAEBString(value, env)
			if valueErr != nil {
				return valueErr
			}
			rebuilt[interpolatedKey] = interpolatedValue
		}
		p.Client.Headers = rebuilt
	}
	for i := range p.DenySignals.CustomBodyMarkers {
		interpolate(&p.DenySignals.CustomBodyMarkers[i])
	}
	return err
}

func interpolateAEBString(value string, env map[string]string) (string, error) {
	var missing string
	interpolated := aebVariable.ReplaceAllStringFunc(value, func(variable string) string {
		name := variable[1:]
		if replacement, ok := env[name]; ok {
			return replacement
		}
		if replacement, ok := os.LookupEnv(name); ok {
			return replacement
		}
		missing = name
		return variable
	})
	if missing != "" {
		return "", fmt.Errorf("required environment variable %s is not set", missing)
	}
	return interpolated, nil
}
