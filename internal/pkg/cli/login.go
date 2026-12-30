package cli

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/andrewheberle/simplecommand"
	"github.com/andrewheberle/ssh-ca-client/internal/pkg/cert"
	"github.com/andrewheberle/ssh-ca-client/internal/pkg/identity"
	"github.com/bep/simplecobra"
	"golang.org/x/crypto/ssh"
)

type loginCommand struct {
	skipAgent bool
	lifetime  time.Duration
	add       bool
	force     bool

	identity loginIdentity

	logger *slog.Logger

	*simplecommand.Command
}

// loginIdentity is the part of the user identity used by the login command,
// such as an [*identity.User]
type loginIdentity interface {
	Obtain(ctx context.Context, opts ...identity.ObtainOption) error
	AddToAgent() error
	Certificate() (*ssh.Certificate, error)
}

func (c *loginCommand) Init(cd *simplecobra.Commandeer) error {
	if err := c.Command.Init(cd); err != nil {
		return err
	}

	cmd := cd.CobraCommand
	cmd.Flags().BoolVar(&c.skipAgent, "skip-agent", false, "Skip adding SSH key and certificate to ssh-agent")
	cmd.Flags().DurationVar(&c.lifetime, "life", time.Hour*24, "Lifetime of SSH certificate")
	cmd.Flags().BoolVar(&c.add, "add", false, "Add existing certificate to SSH agent")
	cmd.Flags().BoolVar(&c.force, "force", false, "Get a new certificate even if the current one has more than 50% of its lifetime left")

	return nil
}

func (c *loginCommand) PreRun(this, runner *simplecobra.Commandeer) error {
	if err := c.Command.PreRun(this, runner); err != nil {
		return err
	}

	// set up logger
	logger, err := logger(this)
	if err != nil {
		return fmt.Errorf("could not set up logger: %w", err)
	}
	c.logger = logger

	// --add only adds the existing certificate, so these would be ignored
	if c.add {
		for _, name := range []string{"force", "life", "skip-agent"} {
			if this.CobraCommand.Flags().Changed(name) {
				return fmt.Errorf("%w: --add cannot be used with --%s", ErrInvalidFlags, name)
			}
		}
	}

	c.logger.Debug("attempting load config", "command", this.CobraCommand.Name())

	// load config
	config, err := loadconfig(this, logger)
	if err != nil {
		return err
	}

	user, err := identity.NewUser(config, identity.WithLifetime(c.lifetime), identity.WithLogger(c.logger), identity.WithCallbackPrompt(terminalPrompt()))
	if err != nil {
		return err
	}
	c.identity = user

	return nil
}

func (c *loginCommand) Run(ctx context.Context, cd *simplecobra.Commandeer, args []string) error {
	// just add if requested
	if c.add {
		c.logger.Info("attempting to add current certificate to ssh-agent")
		return c.identity.AddToAgent()
	}

	// check life is not more than 50% done
	if existing, err := c.identity.Certificate(); err == nil {
		// check expiry
		if !cert.RenewalDue(existing, 0.5, time.Now()) {
			if !c.force {
				c.logger.Info("skipping renewal as current certificate has more than 50% of its lifetime left")

				return nil

			} else {
				c.logger.Info("renewal forced despite current certificate having more than 50% of its lifetime left")
			}
		}
	}

	// this blocks until any interactive login completes, times out or is
	// cancelled (CTRL-C)
	reqErr := c.identity.Obtain(ctx, identity.WithoutAgent)

	if reqErr != nil {
		if ctx.Err() != nil {
			c.logger.Info("login cancelled")
		}

		return reqErr
	}

	c.logger.Info("obtained new certificate")

	if !c.skipAgent {
		c.logger.Info("attempting to add certificate to ssh-agent")
		if err := c.identity.AddToAgent(); err != nil {
			return fmt.Errorf("could not add certificate to ssh-agent: %w", err)
		}
	}

	return nil
}
