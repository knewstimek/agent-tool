package protocol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"agent-tool/common"
	"agent-tool/internal/vault"
	"agent-tool/tools/ssh"
	"github.com/hirochachacha/go-smb2"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type SMBInput struct {
	SSHProfile        string `json:"ssh_profile,omitempty" jsonschema:"Optional SSH profile. Defaults to the saved route."`
	ConnectionProfile string `json:"connection_profile" jsonschema:"SMB vault profile"`
	Operation         string `json:"operation" jsonschema:"list, read or write"`
	Path              string `json:"path,omitempty" jsonschema:"Share-relative path. Defaults to root for list."`
	Content           string `json:"content,omitempty" jsonschema:"UTF-8 text for write, up to 32768 bytes"`
	Overwrite         bool   `json:"overwrite,omitempty" jsonschema:"Allow replacing an existing file"`
}

func RegisterSMB(server *mcp.Server) {
	common.SafeAddTool(server, &mcp.Tool{Name: "smb", Description: "Use an SMB profile to list up to 100 entries or read and write UTF-8 files up to 32 KiB. Use share-relative paths."}, handleSMB)
}

func smbPath(name string) (string, error) {
	if name == "" || name == "." {
		return ".", nil
	}
	name = strings.ReplaceAll(name, "/", "\\")
	for _, p := range strings.Split(name, "\\") {
		if strings.TrimRight(p, " .") == "" || strings.ContainsAny(p, ":*?\"<>|\x00") || strings.TrimRight(p, " .") != p {
			return "", fmt.Errorf("invalid share-relative path")
		}
	}
	return name, nil
}

func handleSMB(ctx context.Context, _ *mcp.CallToolRequest, in SMBInput) (*mcp.CallToolResult, Output, error) {
	name, err := smbPath(in.Path)
	if err != nil {
		return result("", err)
	}
	if in.Operation != "list" && in.Operation != "read" && in.Operation != "write" || name == "." && in.Operation != "list" || in.Operation != "write" && (in.Content != "" || in.Overwrite) {
		return result("", fmt.Errorf("use list, read or write with matching fields"))
	}
	if err := allowedPayload(in.Content); err != nil {
		return result("", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c, err := vault.Resolve(ctx, vault.SMB, in.ConnectionProfile)
	if err != nil {
		return result("", err)
	}
	route, err := ssh.SelectRoute(in.SSHProfile, c.SSHProfile)
	if err != nil {
		return result("", err)
	}
	ctx, cleanup, err := ssh.WithRoute(ctx, route)
	if err != nil {
		return result("", err)
	}
	defer cleanup()
	conn, err := dial(ctx, address(c), common.GetAllowSSHPrivate(), "ssh", false)
	if err != nil {
		return result("", fmt.Errorf("SMB connection failed; check host and allow_ssh_private"))
	}
	defer conn.Close()
	d := smb2.Dialer{Negotiator: smb2.Negotiator{RequireMessageSigning: true}, Initiator: &smb2.NTLMInitiator{User: c.User, Domain: c.Domain, Password: c.Password}}
	s, err := d.DialContext(ctx, conn)
	if err != nil {
		return complete(ctx, c, "", err)
	}
	defer s.Logoff()
	share, err := s.WithContext(ctx).Mount(c.Share)
	if err != nil {
		return complete(ctx, c, "", err)
	}
	defer share.Umount()
	text, err := fileOperation(share.WithContext(ctx), name, in)
	return complete(ctx, c, text, err)
}

func fileOperation(share *smb2.Share, name string, in SMBInput) (string, error) {
	if in.Operation == "write" {
		flags := os.O_CREATE | os.O_WRONLY
		if in.Overwrite {
			flags |= os.O_TRUNC
		} else {
			flags |= os.O_EXCL
		}
		f, err := share.OpenFile(name, flags, 0600)
		if err != nil {
			return "", err
		}
		n, err := io.WriteString(f, in.Content)
		return fmt.Sprintf("wrote %d bytes", n), errors.Join(err, f.Close())
	}
	f, err := share.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if in.Operation == "read" {
		data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		return string(data), err
	}
	entries, err := f.Readdir(101)
	if err != nil && err != io.EOF {
		return "", err
	}
	var b strings.Builder
	for i, e := range entries {
		if i == 100 {
			b.WriteString("[truncated]")
			break
		}
		fmt.Fprintf(&b, "%s\t%d", e.Name(), e.Size())
		if e.IsDir() {
			b.WriteString("\tdir")
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}
