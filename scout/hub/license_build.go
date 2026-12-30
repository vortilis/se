// license_build.go builds the licensing subsystem of a VorPilot Server process:
// the license
// manager with its provider, storage and watchers, the K8s Secret storage and
// watcher in a cluster, the validator — leader-only under leader election,
// direct otherwise — the read-only observer, and the Resolver over it all.
// The core's config says whether licensing is required and which role and mode
// the process runs; everything else comes from the license's own settings
// (licensingconfig).
//
// Modes:
//   - no licensing (LicensingRequired=false — a standalone Scout outside a cluster;
//     in a cluster Prepare refuses it): no manager; the Resolver still
//     exists, so the diagnostics say "no license"
//   - a hub (LicensingRequired=true): always a manager, whatever license it finds or
//     does not find — without one the hub runs free
//
// K8sSecretStorage/SecretWatcher activate only in a cluster (env.client != nil),
// enabling instant license propagation across replicas.
package hub

import (
	"path/filepath"

	"vortilis.com/vorpilot/internal/config"
	"vortilis.com/vorpilot/internal/enterprise/buildtier"
	"vortilis.com/vorpilot/internal/enterprise/leadership"
	"vortilis.com/vorpilot/internal/enterprise/licensing"
	"vortilis.com/vorpilot/internal/enterprise/licensingconfig"
	logpkg "vortilis.com/vorpilot/pkg/logger"
)

// licensingDeps groups all licensing-related components produced by
// buildLicensing. Fields may be nil depending on mode (no licensing) and
// in-cluster availability.
type licensingDeps struct {
	manager          *licensing.LicenseManager
	watcher          *licensing.LicenseWatcher
	validator        *licensing.LicenseValidator
	observer         *licensing.LicenseValidator // read-only check where the license is not written (initLicenseObserver)
	fileStorage      *licensing.FileStorage
	platformProvider licensing.OnlineLicenseProvider
	secretWatcher    *licensing.SecretWatcher
	k8sSecretStorage *licensing.K8sSecretStorage

	// resolver says what the hub may do under the license it holds, or under none.
	// Always non-nil (constructed at the end of buildLicensing).
	resolver *licensing.Resolver
}

// buildLicensing sets up the entire licensing subsystem and registers its
// validator with the LeaseManager (leader-only). Nothing starts here
// (license_lifecycle.go does).
func buildLicensing(
	cfg *config.Config,
	lic *licensingconfig.Config,
	env licenseEnv,
	leaseManager *leadership.LeaseManager,
	log *logpkg.Logger,
) licensingDeps {
	var deps licensingDeps
	initLicenseManager(&deps, cfg, lic, env, log)
	initLicenseSecret(&deps, lic, env, log)
	initLicenseValidator(&deps, cfg, lic, leaseManager, log)
	deps.resolver = licensing.NewResolver(deps.manager, licensing.ModeStandalone, log)
	return deps
}

func initLicenseManager(deps *licensingDeps, cfg *config.Config, lic *licensingconfig.Config, env licenseEnv, log *logpkg.Logger) {
	if !cfg.LicensingRequired {
		// A standalone Scout without licensing — no license manager.
		log.TypedInfo(logpkg.LogTypeLicensing, "Licensing not required: no license manager")
		return
	}

	platformKey, err := licensing.PlatformPublicKey()
	if err != nil {
		log.TypedWarnf(logpkg.LogTypeLicensing, "failed to load the licensing platform's public key: %v", err)
		return
	}
	filePath := lic.LicenseFilePath
	if filePath == "" {
		filePath = licensing.DefaultLicenseFilePath()
	}
	if lic.MountPath != "" && env.client != nil {
		filePath = filepath.Join(lic.MountPath, "license")
		log.TypedInfof(logpkg.LogTypeLicensing, "Using mount path for license: %s", filePath)
	}

	provider := licensing.NewRemoteProvider(
		licensing.ProviderPlatform, platformKey, licensing.PlatformURL, lic.RequestTimeout)
	encCfg := licensing.EncryptionConfig{Enabled: lic.EncryptionEnabled, SaltFilePath: lic.SaltFilePath}
	deps.manager = licensing.NewLicenseManager(filePath, licensing.ModeStandalone, encCfg, log)
	deps.manager.SetProvider(provider)
	deps.manager.SetFingerprintProvider(env.provider)
	deps.manager.SetOfflineGraceDays(lic.OfflineGraceDays)
	if err := deps.manager.Load(); err != nil {
		log.TypedWarnf(logpkg.LogTypeLicensing, "license not loaded: %v", err)
	}
	deps.watcher = licensing.NewLicenseWatcher(deps.manager, licensing.WatcherConfig{
		WatchInterval:    lic.WatchInterval,
		DebounceInterval: lic.DebounceInterval,
	}, log)
	deps.fileStorage = licensing.NewFileStorage(filePath, encCfg, log)
	deps.platformProvider = provider
	log.TypedInfof(logpkg.LogTypeLicensing, "LicenseManager initialized (state=%s, plan=%s, mode=%s, url=%s, env=%s)",
		deps.manager.State(), deps.manager.Plan(), deps.manager.Mode(), licensing.PlatformURL, buildtier.Tier)
}

// initLicenseSecret builds the store and the watcher of the scout-license Secret, in a
// cluster only.
func initLicenseSecret(deps *licensingDeps, lic *licensingconfig.Config, env licenseEnv, log *logpkg.Logger) {
	if env.client == nil {
		return
	}
	deps.k8sSecretStorage = licensing.NewK8sSecretStorage(env.client, env.namespace, log)
	log.TypedInfof(logpkg.LogTypeLicensing, "K8sSecretStorage initialized (namespace=%s)", env.namespace)
	if deps.manager != nil {
		deps.secretWatcher = licensing.NewSecretWatcher(env.client, env.namespace, deps.manager, licensing.WatcherConfig{
			WatchInterval:    lic.WatchInterval,
			DebounceInterval: lic.DebounceInterval,
		}, log)
		log.TypedInfo(logpkg.LogTypeLicensing, "SecretWatcher initialized")
	}
}

func initLicenseValidator(
	deps *licensingDeps,
	cfg *config.Config,
	lic *licensingconfig.Config,
	leaseManager *leadership.LeaseManager,
	log *logpkg.Logger,
) {
	// The observer first: it is the writer's successor when this replica stops leading.
	initLicenseObserver(deps, cfg, lic, leaseManager, log)

	// Create validator after K8sSecretStorage so it can use Secret for the license in standalone mode
	if deps.platformProvider != nil && cfg.IsMainRole() {
		deps.validator = licensing.NewLicenseValidator(
			deps.manager, deps.platformProvider, deps.fileStorage,
			licensing.AsLicenseSecretStorage(deps.k8sSecretStorage),
			licensing.ValidatorConfig{
				ValidationInterval:        lic.ValidationInterval,
				OfflineGraceDays:          lic.OfflineGraceDays,
				InvalidRetryInterval:      lic.InvalidRetryInterval,
				FileRevalidateMinInterval: lic.FileRevalidateMinInterval,
				Successor:                 deps.observer,
			},
			log)
	}

	// The watcher asks the validator to check a certificate it did not fetch itself — but
	// ONLY where the file is the store.
	//
	// Under leader election it is not: the license file is a projection of a shared K8s
	// Secret, so the leader's write appears on every replica, none of them fetched it, and
	// a hook here would have all of them answer by validating and writing their own
	// certificate back into the same Secret — which projects again. Cross-replica
	// propagation is the Secret watcher's job and validation is the leader's; a follower
	// writing the shared Secret is the exact invariant RunWhenLeader exists to hold.
	if deps.watcher != nil && deps.validator != nil && leaseManager == nil {
		deps.watcher.SetRevalidateHook(deps.validator.RevalidateNow)
	}

	// Register validator with LeaseManager (runs only on leader in standalone mode)
	if leaseManager != nil && deps.validator != nil {
		leaseManager.RunWhenLeader("validator", deps.validator.RunEpoch)
	}
}

// initLicenseObserver builds the read-only validator for every process that
// holds the license but does not write it: the replicas of a leader-elected Scout
// (skipping while they lead — the writing validator asks the platform there) and the
// consumer roles (kube-proxy, scout-pf), which run no writer at all. Each asks the platform
// itself, so a revocation reaches it at the next check instead of two weeks later through the
// offline-grace ceiling, and editing the Secret cannot undo it.
func initLicenseObserver(
	deps *licensingDeps,
	cfg *config.Config,
	lic *licensingconfig.Config,
	leaseManager *leadership.LeaseManager,
	log *logpkg.Logger,
) {
	if deps.platformProvider == nil || deps.manager == nil {
		return
	}
	var skip func() bool
	switch {
	case !cfg.IsMainRole():
		// No writer in this process: observe always.
	case leaseManager != nil:
		skip = leaseManager.IsLeader
	default:
		return // single process with the writer running directly
	}
	deps.observer = licensing.NewLicenseValidator(
		deps.manager, deps.platformProvider, deps.fileStorage, nil,
		licensing.ValidatorConfig{
			ValidationInterval:   lic.ValidationInterval,
			OfflineGraceDays:     lic.OfflineGraceDays,
			InvalidRetryInterval: lic.InvalidRetryInterval,
			ReadOnly:             true,
			Skip:                 skip,
		},
		log)
}
