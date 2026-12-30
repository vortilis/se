// metrics.go counts sign-ins: a GetSession that opens a seat for a user who
// held none (admitted) or is turned away because every seat is taken
// (refused_seats). A user's later GetSession calls — the UI polls every minute
// — touch the seat they hold and are not sign-ins. GetSession runs on the
// leader only, so the counter is the hub's.
package oidc

import "github.com/prometheus/client_golang/prometheus"

// Login results.
const (
	LoginAdmitted      = "admitted"
	LoginRefusedSeats  = "refused_seats"
	loginsMetricName   = "scout_logins_total"
	loginsMetricHelp   = "Sign-ins: a session check that gave a user who held no seat one (admitted), or refused them because every seat was taken (refused_seats)."
	loginsMetricResult = "result"
)

// Logins counts sign-ins by result; the hub registers it.
var Logins = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: loginsMetricName,
	Help: loginsMetricHelp,
}, []string{loginsMetricResult})
