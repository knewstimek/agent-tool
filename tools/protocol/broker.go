package protocol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"agent-tool/common"
	"agent-tool/internal/vault"
	"github.com/eclipse/paho.golang/packets"
	"github.com/eclipse/paho.golang/paho"
	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl/plain"
)

func runMQTT(ctx context.Context, conn net.Conn, c vault.Credentials, in BrokerInput) (string, error) {
	messages := make(chan string, 1)
	receive := func(r paho.PublishReceived) (bool, error) {
		select {
		case messages <- r.Packet.Topic + "\n" + string(r.Packet.Payload):
		default:
		}
		return true, nil
	}
	client := paho.NewClient(paho.ClientConfig{Conn: packets.NewThreadSafeConn(conn), OnPublishReceived: []func(paho.PublishReceived) (bool, error){receive}})
	limit := uint32(maxBytes + 4096)
	ack, err := client.Connect(ctx, &paho.Connect{CleanStart: true, Username: c.User, UsernameFlag: c.User != "", Password: []byte(c.Password), PasswordFlag: c.Password != "", Properties: &paho.ConnectProperties{MaximumPacketSize: &limit}})
	if err != nil {
		// The client error carries only the optional reason string, not the code.
		if ack != nil && ack.ReasonCode >= 0x80 {
			return "", errors.New((&packets.Connack{ReasonCode: ack.ReasonCode}).Reason())
		}
		return "", err
	}
	defer client.Disconnect(&paho.Disconnect{})
	if in.Operation == "publish" {
		_, err := client.Publish(ctx, &paho.Publish{Topic: in.Topic, QoS: 1, Payload: []byte(in.Payload)})
		return "published", err
	}
	sub, err := client.Subscribe(ctx, &paho.Subscribe{Subscriptions: []paho.SubscribeOptions{{Topic: in.Topic, QoS: 1}}})
	if err != nil {
		if sub != nil && len(sub.Reasons) == 1 && sub.Reasons[0] >= 0x80 {
			return "", errors.New((&packets.Suback{Reasons: sub.Reasons}).Reason(0))
		}
		return "", err
	}
	select {
	case msg := <-messages:
		return msg, nil
	case <-ctx.Done():
		return "", ctx.Err()
	case <-client.Done():
		return "", fmt.Errorf("disconnected")
	}
}

func runAMQP(ctx context.Context, conn net.Conn, c vault.Credentials, in BrokerInput) (string, error) {
	client, err := amqp.Open(conn, amqp.Config{Locale: "en_US", Vhost: c.Database, SASL: []amqp.Authentication{&amqp.PlainAuth{Username: c.User, Password: c.Password}}})
	if err != nil {
		return "", err
	}
	defer client.Close()
	ch, err := client.Channel()
	if err != nil {
		return "", err
	}
	defer ch.Close()
	switch in.Operation {
	case "inspect":
		q, err := ch.QueueInspect(in.Topic)
		return fmt.Sprintf("messages=%d consumers=%d", q.Messages, q.Consumers), err
	case "read":
		msg, ok, err := ch.Get(in.Topic, false)
		if err != nil {
			return "", err
		}
		if !ok {
			return "empty queue", nil
		}
		return string(msg.Body), msg.Nack(false, true)
	default:
		if err := ch.Confirm(false); err != nil {
			return "", err
		}
		returned := ch.NotifyReturn(make(chan amqp.Return, 1))
		confirmation, err := ch.PublishWithDeferredConfirmWithContext(ctx, "", in.Topic, true, false, amqp.Publishing{ContentType: "text/plain", Body: []byte(in.Payload)})
		if err != nil {
			return "", err
		}
		ok, err := confirmation.WaitContext(ctx)
		if err != nil || !ok {
			return "", fmt.Errorf("broker did not confirm the message; use inspect before publishing again")
		}
		select {
		case <-returned:
			return "", fmt.Errorf("message not delivered: no queue named %q in the profile vhost", in.Topic)
		default:
			return "published", nil
		}
	}
}

func allowedBroker(c vault.Credentials, addr string) bool {
	if addr == address(c) {
		return true
	}
	for _, item := range strings.Split(c.Brokers, ",") {
		if addr != "" && addr == strings.TrimSpace(item) {
			return true
		}
	}
	return false
}

// A named metadata lookup in DialLeader can create a missing topic.
func existingPartition(ctx context.Context, d *kafka.Dialer, addr string, in BrokerInput) (*kafka.Conn, error) {
	bootstrap, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer bootstrap.Close()
	parts, err := bootstrap.ReadPartitions()
	if err != nil {
		return nil, err
	}
	for _, p := range parts {
		if p.Topic == in.Topic && p.ID == in.Partition {
			return d.DialPartition(ctx, "tcp", addr, p)
		}
	}
	return nil, kafka.UnknownTopicOrPartition
}

func runKafka(ctx context.Context, c vault.Credentials, in BrokerInput) (string, error) {
	d := kafka.Dialer{DialFunc: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !allowedBroker(c, addr) {
			return nil, fmt.Errorf("partition leader is not in the profile; ask the user to add it with vault put kafka --brokers")
		}
		return dial(ctx, addr, common.GetAllowRedisPrivate(), "redis", *c.TLS)
	}}
	if c.User != "" {
		d.SASLMechanism = plain.Mechanism{Username: c.User, Password: c.Password}
	}
	var conn *kafka.Conn
	var err error
	if in.Operation == "publish" {
		conn, err = d.DialLeader(ctx, "tcp", address(c), in.Topic, in.Partition)
	} else {
		conn, err = existingPartition(ctx, &d, address(c), in)
	}
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if in.Operation == "publish" {
		if err := conn.SetRequiredAcks(-1); err != nil {
			return "", err
		}
		_, err := conn.WriteMessages(kafka.Message{Value: []byte(in.Payload)})
		return "published", err
	}
	first, err := conn.ReadFirstOffset()
	if err != nil {
		return "", err
	}
	end, err := conn.ReadLastOffset()
	if err != nil {
		return "", err
	}
	if in.Operation == "offsets" {
		return fmt.Sprintf("first=%d end_exclusive=%d", first, end), nil
	}
	offset := first
	if in.Offset != nil {
		offset = *in.Offset
	}
	if offset >= end {
		return "no message at or beyond offset", nil
	}
	if _, err := conn.Seek(offset, kafka.SeekAbsolute); err != nil {
		return "", err
	}
	msg, err := conn.ReadMessage(maxBytes)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("offset=%d\n%s", msg.Offset, msg.Value), nil
}
