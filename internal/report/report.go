// Package report holds the building blocks shared by every check that
// produces a report: sections of findings with a status.
//
// Status order is info < ok < warn < fail; a section's status is the worst
// of its findings and must only be raised through Section.Add.
package report

import "fmt"

type Status string

const (
	StatusInfo Status = "info"
	StatusOK   Status = "ok"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
)

func (s Status) Rank() int {
	switch s {
	case StatusOK:
		return 1
	case StatusWarn:
		return 2
	case StatusFail:
		return 3
	}
	return 0
}

// Worst returns the most severe of the given statuses (info if none).
func Worst(ss ...Status) Status {
	w := StatusInfo
	for _, s := range ss {
		if s.Rank() > w.Rank() {
			w = s
		}
	}
	return w
}

type Finding struct {
	Status  Status `json:"status"`
	Message string `json:"message"`
}

// Section is one block of a report. Details is a section-specific payload
// that the frontend shows with a dedicated renderer keyed by ID.
type Section struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	Status   Status    `json:"status"`
	Records  []string  `json:"records,omitempty"`
	Findings []Finding `json:"findings"`
	Details  any       `json:"details,omitempty"`
}

func New(id, title string) *Section {
	return &Section{ID: id, Title: title, Status: StatusInfo, Findings: []Finding{}}
}

// Add appends a finding and raises the section status if needed.
func (s *Section) Add(st Status, format string, a ...any) {
	s.Findings = append(s.Findings, Finding{Status: st, Message: fmt.Sprintf(format, a...)})
	if st.Rank() > s.Status.Rank() {
		s.Status = st
	}
}
