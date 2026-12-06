// Package mqttpub publishes a batch of messages to an MQTT broker and disconnects: connect,
// publish everything at QoS 1, wait for every acknowledgement, disconnect. No reconnects.
package mqttpub

import (
	"context"
	"errors"
	"fmt"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"

	"github.com/csobrinho/uci-inform/internal/hass"
)

const (
	// defaultTimeout bounds the connect and all acknowledgements when Options.Timeout is unset.
	defaultTimeout = 15 * time.Second

	// qosAtLeastOnce: the broker acknowledges every message (PUBACK), so Publish knows it arrived.
	qosAtLeastOnce = 1

	// disconnectQuiesceMillis is how long Disconnect waits for in-flight work to finish before closing the
	// connection, in milliseconds (paho's unit). Every publish is already acknowledged by then.
	disconnectQuiesceMillis = 250
)

// Options configures the connection.
type Options struct {
	URL      string // tcp://host:1883, ssl://host:8883, ws://...
	Username string
	Password string
	ClientID string
	Timeout  time.Duration // For connect and for all acknowledgements; default defaultTimeout.
}

// Publish sends msgs and disconnects. It returns when every message is acknowledged, on the first
// error, or when ctx is done or the timeout expires.
func Publish(ctx context.Context, opt Options, msgs []hass.Message) error {
	if opt.Timeout <= 0 {
		opt.Timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()

	o := mqtt.NewClientOptions().
		AddBroker(opt.URL).
		SetClientID(opt.ClientID).
		SetUsername(opt.Username).
		SetPassword(opt.Password).
		SetCleanSession(true).
		SetAutoReconnect(false).
		SetConnectRetry(false).
		SetConnectTimeout(opt.Timeout).
		SetWriteTimeout(opt.Timeout).
		SetOrderMatters(false)
	client := mqtt.NewClient(o)

	if err := wait(ctx, client.Connect()); err != nil {
		return fmt.Errorf("mqtt: connect %s: %w", opt.URL, err)
	}
	defer client.Disconnect(disconnectQuiesceMillis)

	tokens := make([]mqtt.Token, len(msgs))
	for i, m := range msgs {
		tokens[i] = client.Publish(m.Topic, qosAtLeastOnce, m.Retain, m.Payload)
	}
	for i, t := range tokens {
		if err := wait(ctx, t); err != nil {
			return fmt.Errorf("mqtt: publish %s: %w", msgs[i].Topic, err)
		}
	}
	return nil
}

func wait(ctx context.Context, t mqtt.Token) error {
	select {
	case <-t.Done():
		return t.Error()
	case <-ctx.Done():
		return errors.Join(errors.New("timed out"), ctx.Err())
	}
}
