package httpreq

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gopkg.in/yaml.v3"
)

type apiOperation struct {
	ID         string `yaml:"operationId" json:"operation_id,omitempty"`
	Summary    string `yaml:"summary" json:"summary,omitempty"`
	Parameters []struct {
		Name     string
		In       string
		Required bool
		Ref      string `yaml:"$ref"`
	} `yaml:"parameters" json:"-"`
	RequestBody *struct{ Required bool } `yaml:"requestBody" json:"-"`
}
type apiSpec struct {
	OpenAPI string
	Swagger string
	Base    string `yaml:"basePath"`
	Paths   map[string]yaml.Node
}

func apiIndex(body io.Reader, filter string, redact func(string) string, limit int) (*mcp.CallToolResult, HTTPReqOutput, error) {
	const maxSpec = 8 << 20
	data, err := io.ReadAll(io.LimitReader(body, maxSpec+1))
	if err != nil || len(data) > maxSpec {
		return errorResult("cannot read specification or exceeds 8 MiB")
	}
	var spec apiSpec
	if yaml.Unmarshal(data, &spec) != nil || !strings.HasPrefix(spec.OpenAPI, "3.") && spec.Swagger != "2.0" {
		return errorResult("provide a JSON or YAML OpenAPI 3 or Swagger 2 specification URL")
	}
	version := "OpenAPI " + spec.OpenAPI
	if spec.Swagger == "2.0" {
		version = "Swagger 2.0"
	}
	paths := make([]string, 0, len(spec.Paths))
	for p := range spec.Paths {
		// Extension fields (x-...) sit beside the paths and hold any value type.
		if strings.HasPrefix(p, "/") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	filter = strings.ToLower(filter)
	var out strings.Builder
	out.WriteString(version + "\n")
	total := 0
	for _, p := range paths {
		var methods map[string]yaml.Node
		item := spec.Paths[p]
		if item.Decode(&methods) != nil {
			return errorResult("invalid specification: path " + redact(p) + " must be an object of HTTP methods")
		}
		var shared apiOperation
		if v, ok := methods["parameters"]; ok {
			v.Decode(&shared.Parameters)
		}
		for _, method := range []string{"get", "post", "put", "patch", "delete", "head", "options", "trace"} {
			n, ok := methods[method]
			if !ok {
				continue
			}
			var op apiOperation
			if n.Decode(&op) != nil {
				continue
			}
			line := strings.ToUpper(method) + " " + spec.Base + p + " " + op.ID + " " + op.Summary
			if !strings.Contains(strings.ToLower(line), filter) {
				continue
			}
			total++
			for _, arg := range append(shared.Parameters, op.Parameters...) {
				if arg.Ref != "" {
					line += " " + arg.Ref
					continue
				}
				line += " " + arg.In + "." + arg.Name
				if arg.Required {
					line += "*"
				}
			}
			if op.RequestBody != nil {
				line += " body"
				if op.RequestBody.Required {
					line += "*"
				}
			}
			line = redact(strings.Join(strings.Fields(line), " "))
			if out.Len()+len(line)+1 > limit-64 {
				out.WriteString("[truncated; narrow filter]\n")
				return apiResult(out.String())
			}
			out.WriteString(line + "\n")
		}
	}
	fmt.Fprintf(&out, "%d matches", total)
	return apiResult(out.String())
}
func apiResult(s string) (*mcp.CallToolResult, HTTPReqOutput, error) {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}, HTTPReqOutput{Result: s, StatusCode: 200}, nil
}
