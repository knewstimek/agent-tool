package protocol

import (
	"context"
	"net"
	"testing"
	"time"

	"agent-tool/internal/vault"
	"github.com/eclipse/paho.golang/packets"
	"github.com/segmentio/kafka-go"
	wire "github.com/segmentio/kafka-go/protocol"
	"github.com/segmentio/kafka-go/protocol/apiversions"
	"github.com/segmentio/kafka-go/protocol/metadata"
)

func TestBoundaries(t *testing.T) {
	for _, p := range []string{"../item", "/absolute", "c:/x", "a\\..\\b", "dir/file:stream", "x/.. /a"} {
		if _, err := smbPath(p); err == nil {
			t.Fatal("invalid path accepted")
		}
	}
	if p, err := smbPath("dir/file"); err != nil || p != "dir\\file" {
		t.Fatal("bad relative path")
	}
	c := vault.Credentials{Host: "broker.invalid", Port: 9092, Brokers: "node.invalid:9093"}
	if !allowedBroker(c, address(c)) || !allowedBroker(c, "node.invalid:9093") || allowedBroker(c, "node.invalid:9094") {
		t.Fatal("incorrect broker allowlist")
	}
	if _, err := dial(t.Context(), "169.254.169.254:1234", true, "redis", false); err == nil {
		t.Fatal("metadata endpoint accepted")
	}
}

func TestMQTTExchange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline, _ := ctx.Deadline()
	client.SetDeadline(deadline)
	server.SetDeadline(deadline)
	go func() {
		defer server.Close()
		p, err := packets.ReadPacket(server)
		if err != nil || p.Type != packets.CONNECT {
			return
		}
		server.Write([]byte{0x20, 3, 0, 0, 0})
		p, err = packets.ReadPacket(server)
		if err != nil || p.Type != packets.PUBLISH {
			return
		}
		msg := p.Content.(*packets.Publish)
		if msg.Topic != "events" || string(msg.Payload) != "test" || msg.QoS != 1 {
			return
		}
		server.Write([]byte{0x40, 2, byte(msg.PacketID >> 8), byte(msg.PacketID)})
		packets.ReadPacket(server)
	}()
	if got, err := runMQTT(ctx, client, vault.Credentials{}, BrokerInput{Operation: "publish", Topic: "events", Payload: "test"}); err != nil || got != "published" {
		t.Fatal(got, err)
	}
}

func TestKafkaLookupNeverRequestsMissingTopic(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	deadline, _ := ctx.Deadline()
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	d := kafka.Dialer{DialFunc: func(context.Context, string, string) (net.Conn, error) { return a, nil }}
	done := make(chan error, 1)
	go func() {
		_, err := existingPartition(ctx, &d, "broker.invalid:9092", BrokerInput{Topic: "missing"})
		done <- err
	}()
	v, id, _, _, err := wire.ReadRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.WriteResponse(b, v, id, &apiversions.Response{ApiKeys: []apiversions.ApiKeyResponse{{ApiKey: 3, MinVersion: 1, MaxVersion: 6}}}); err != nil {
		t.Fatal(err)
	}
	v, id, _, msg, err := wire.ReadRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	if req, ok := msg.(*metadata.Request); !ok || len(req.TopicNames) != 0 {
		t.Fatal("lookup requested a topic by name")
	}
	if err := wire.WriteResponse(b, v, id, &metadata.Response{}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != kafka.UnknownTopicOrPartition {
		t.Fatal(err)
	}
}
