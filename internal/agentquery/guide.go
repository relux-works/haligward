package agentquery

import (
	"fmt"
	"strings"
)

// GuideWorkflow describes one concrete repeatable agent workflow for a topic or dimension.
type GuideWorkflow struct {
	Name    string   `json:"name"`
	Trigger string   `json:"trigger,omitempty"`
	Steps   []string `json:"steps"`
}

// GuideTopic holds concise English instructions explaining how an AI agent should operate on a topic.
type GuideTopic struct {
	Topic        string          `json:"topic"`
	Purpose      string          `json:"purpose,omitempty"`
	WhenToUse    string          `json:"when_to_use,omitempty"`
	Rules        []string        `json:"rules,omitempty"`
	Workflows    []GuideWorkflow `json:"workflows,omitempty"`
	AntiPatterns []string        `json:"anti_patterns,omitempty"`
	Extra        map[string]any  `json:"extra,omitempty"`
}

// GuideTOCEntry is a lightweight pointer included inside schema() for progressive disclosure.
type GuideTOCEntry struct {
	Topic          string `json:"topic"`
	Purpose        string `json:"purpose,omitempty"`
	RulesCount     int    `json:"rules_count"`
	WorkflowsCount int    `json:"workflows_count"`
	Fetch          string `json:"fetch"`
}

// GuideTOC is the compact guide index surfaced inside schema() without dumping full playbooks.
type GuideTOC struct {
	HowToFetch string          `json:"how_to_fetch"`
	Topics     []GuideTOCEntry `json:"topics"`
}

// Guide registers a named English agent playbook topic on the schema and auto-enables
// the built-in guide(topic=...) query operation for progressive disclosure.
func (s *Schema[T]) Guide(topic string, g GuideTopic) {
	if s.guides == nil {
		s.guides = make(map[string]GuideTopic)
	}
	if g.Topic == "" {
		g.Topic = topic
	}
	if _, exists := s.guides[topic]; !exists {
		s.guideOrder = append(s.guideOrder, topic)
	}
	s.guides[topic] = g

	if _, registered := s.operations["guide"]; !registered {
		s.OperationWithMetadata("guide", s.handleGuideOp, OperationMetadata{
			Description: "Fetch concise English agent operating instructions (all topics or a single topic).",
			Parameters: []ParameterDef{
				{Name: "topic", Type: "string", Optional: true, Description: "Topic name from schema().guides"},
			},
			Examples: []string{`guide()`, `guide(topic="release")`},
		})
	}
}

// GuideTOC builds the compact discovery index exposed inside schema().
func (s *Schema[T]) GuideTOC() GuideTOC {
	entries := make([]GuideTOCEntry, 0, len(s.guideOrder))
	for _, name := range s.guideOrder {
		g := s.guides[name]
		entries = append(entries, GuideTOCEntry{
			Topic:          g.Topic,
			Purpose:        g.Purpose,
			RulesCount:     len(g.Rules),
			WorkflowsCount: len(g.Workflows),
			Fetch:          fmt.Sprintf(`guide(topic=%q)`, g.Topic),
		})
	}
	return GuideTOC{
		HowToFetch: `Call guide() for an overview or guide(topic="NAME") for one topic.`,
		Topics:     entries,
	}
}

func (s *Schema[T]) handleGuideOp(ctx OperationContext[T]) (any, error) {
	var want string
	for _, a := range ctx.Statement.Args {
		if a.Key == "topic" || (a.Key == "" && want == "") {
			want = a.Value
		}
	}
	if want == "" {
		topics := make([]GuideTopic, 0, len(s.guideOrder))
		for _, name := range s.guideOrder {
			topics = append(topics, s.guides[name])
		}
		return map[string]any{"toc": s.GuideTOC(), "topics": topics}, nil
	}
	g, ok := s.guides[want]
	if !ok {
		return nil, &Error{
			Code:    ErrNotFound,
			Message: fmt.Sprintf("unknown guide topic %q", want),
			Details: map[string]any{"available_topics": append([]string(nil), s.guideOrder...)},
		}
	}
	return g, nil
}

// RenderGuideMarkdown renders a token-efficient English Markdown playbook from GuideTopics.
func RenderGuideMarkdown(title, overview string, topics []GuideTopic) string {
	var b strings.Builder
	if title != "" {
		fmt.Fprintf(&b, "# %s\n\n", title)
	}
	if overview != "" {
		b.WriteString(strings.TrimSpace(overview) + "\n\n")
	}
	for _, g := range topics {
		fmt.Fprintf(&b, "## %s\n", g.Topic)
		if g.Purpose != "" {
			fmt.Fprintf(&b, "- **Purpose:** %s\n", g.Purpose)
		}
		if g.WhenToUse != "" {
			fmt.Fprintf(&b, "- **When to use:** %s\n", g.WhenToUse)
		}
		if len(g.Rules) > 0 {
			b.WriteString("- **Rules:**\n")
			for _, r := range g.Rules {
				fmt.Fprintf(&b, "  - %s\n", r)
			}
		}
		if len(g.Workflows) > 0 {
			b.WriteString("- **Workflows:**\n")
			for _, w := range g.Workflows {
				if w.Trigger != "" {
					fmt.Fprintf(&b, "  - `%s` (%s):\n", w.Name, w.Trigger)
				} else {
					fmt.Fprintf(&b, "  - `%s`:\n", w.Name)
				}
				for _, st := range w.Steps {
					fmt.Fprintf(&b, "    - `%s`\n", st)
				}
			}
		}
		if len(g.AntiPatterns) > 0 {
			b.WriteString("- **Avoid:**\n")
			for _, ap := range g.AntiPatterns {
				fmt.Fprintf(&b, "  - %s\n", ap)
			}
		}
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}
