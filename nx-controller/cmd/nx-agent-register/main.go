// nx-agent-register proves device identity over HTTPS and provisions trusted LuCI TLS.
package main

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"nx-controller/internal/regprotocol"
)

const usage = "usage: nx-agent-register {register -mac MAC -key-file PATH -token-file PATH | discover -mac MAC -key-file PATH | status | discovery-status -key-file PATH} -url HTTPS -poll-file PATH [-ca-file PATH], or nx-agent-register luci-tls -plan PATH -key-file PATH -ca-file PATH -mac MAC -public-key KEY -address IPv4"

type registrationPaths struct {
	challenge string
	register  string
	status    string
}

var registration = registrationPaths{regprotocol.ChallengePath, regprotocol.RegisterPath, regprotocol.StatusPath}
var discovery = registrationPaths{regprotocol.DiscoveryChallengePath, regprotocol.DiscoveryPath, regprotocol.DiscoveryStatusPath}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}

	command := args[0]
	switch command {
	case "luci-tls":
		return runLuCITLS(ctx, args[1:])
	case "register", "discover", "status", "discovery-status":
	default:
		return errors.New(usage)
	}
	start := command == "register" || command == "discover"
	discover := command == "discover" || command == "discovery-status"
	paths := registration
	if discover {
		paths = discovery
	}

	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	endpoint := flags.String("url", "", "controller HTTPS origin")
	caFile := flags.String("ca-file", "", "trusted controller CA in PEM format")
	pollFile := flags.String("poll-file", "", "path to the private polling token")
	var mac, keyFile, tokenFile string
	if start {
		flags.StringVar(&mac, "mac", "", "device WAN MAC address")
	}
	if start || discover {
		flags.StringVar(&keyFile, "key-file", "", "path to the WireGuard private key")
	}
	if command == "register" {
		flags.StringVar(&tokenFile, "token-file", "", "path to the registration token")
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *endpoint == "" || *pollFile == "" {
		return errors.New(usage)
	}
	if (start && mac == "") || ((start || discover) && keyFile == "") || (command == "register" && tokenFile == "") {
		return errors.New(usage)
	}

	api, err := newAPI(*endpoint, *caFile)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()

	var expectedCode string
	if command == "discovery-status" {
		privateKey, err := readWireGuardKey(keyFile)
		if err != nil {
			return err
		}
		expectedCode, err = regprotocol.DiscoveryVerificationCode(base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes()))
		if err != nil {
			return err
		}
	}
	var result regprotocol.Result
	if start {
		var token string
		if command == "register" {
			token, err = readToken(tokenFile, false)
			if err != nil {
				return fmt.Errorf("read registration token: %w", err)
			}
		}
		result, err = register(ctx, api, paths, mac, keyFile, token, *pollFile)
	} else {
		result, err = registrationStatus(ctx, api, paths.status, *pollFile, expectedCode)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func readWireGuardKey(keyFile string) (*ecdh.PrivateKey, error) {
	keyText, err := readPrivateFile(keyFile, false)
	if err != nil {
		return nil, fmt.Errorf("read WireGuard private key: %w", err)
	}
	privateKey, err := regprotocol.ParsePrivateKey(keyText)
	if err != nil {
		return nil, errors.New("invalid WireGuard private key")
	}
	return privateKey, nil
}

func register(ctx context.Context, api *registrationAPI, paths registrationPaths, mac, keyFile, token, pollFile string) (regprotocol.Result, error) {
	var result regprotocol.Result
	mac, err := regprotocol.CanonicalMAC(mac)
	if err != nil {
		return result, err
	}
	privateKey, err := readWireGuardKey(keyFile)
	if err != nil {
		return result, err
	}
	publicKey := base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes())
	var expectedCode string
	if paths == discovery {
		expectedCode, err = regprotocol.DiscoveryVerificationCode(publicKey)
		if err != nil {
			return result, err
		}
	}
	pollSecret, err := preparePollSecret(pollFile)
	if err != nil {
		return result, fmt.Errorf("save polling secret: %w", err)
	}
	if pollSecret == token {
		return result, errors.New("registration token and polling secret must be different")
	}

	var challenge regprotocol.Challenge
	err = api.call(ctx, http.MethodPost, paths.challenge, token,
		regprotocol.ChallengeRequest{MAC: mac, PublicKey: publicKey}, &challenge)
	if err != nil {
		return result, fmt.Errorf("request registration challenge: %w", err)
	}
	peer, err := regprotocol.ParsePublicKey(challenge.ServerKey)
	if err != nil {
		return result, errors.New("invalid registration challenge")
	}
	proof, err := regprotocol.Proof(privateKey, peer, challenge, mac, publicKey)
	if err != nil {
		return result, errors.New("cannot prove ownership for the registration challenge")
	}
	proof, err = regprotocol.BindPoll(proof, pollSecret)
	if err != nil {
		return result, errors.New("cannot bind proof to the polling secret")
	}
	err = api.call(ctx, http.MethodPost, paths.register, token,
		regprotocol.CompleteRequest{ChallengeID: challenge.ID, Proof: proof, PollSecret: pollSecret}, &result)
	if err != nil {
		return result, fmt.Errorf("complete registration: %w (polling secret retained)", err)
	}
	if err := validateResult(result, expectedCode); err != nil {
		return result, fmt.Errorf("confirm registration: %w (polling secret retained)", err)
	}
	return result, nil
}

func registrationStatus(ctx context.Context, api *registrationAPI, path, pollFile, expectedCode string) (regprotocol.Result, error) {
	var result regprotocol.Result
	pollSecret, err := readToken(pollFile, true)
	if err != nil {
		return result, fmt.Errorf("read polling secret: %w", err)
	}
	err = api.call(ctx, http.MethodGet, path, pollSecret, nil, &result)
	if err != nil {
		return result, fmt.Errorf("check registration status: %w", err)
	}
	return result, validateResult(result, expectedCode)
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "nx-agent-register:", err)
		os.Exit(exitStatus(err))
	}
}

func exitStatus(err error) int {
	var failure *responseError
	if errors.As(err, &failure) {
		if failure.registrationNotFound {
			return 3
		}
		if failure.status >= 400 && failure.status < 500 && failure.status != http.StatusTooManyRequests {
			return 4
		}
	}
	return 1
}
