//go:build !js

package mqtt

import paho "github.com/eclipse/paho.mqtt.golang"

func configurePlatformTransport(_ *paho.ClientOptions) {}

