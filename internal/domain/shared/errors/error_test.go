package errors

import (
	stderrors "errors"
	"fmt"
	"sync"
	"testing"
)

func TestDomainErrorWrapImmutabilityAndRace(t *testing.T) {
	const workers = 32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			cause := fmt.Errorf("cause-%d", i)
			wrapped := ErrNotFound.Wrap(cause)
			if !stderrors.Is(wrapped, ErrNotFound) {
				t.Errorf("worker %d: expected errors.Is(wrapped, ErrNotFound) to be true", i)
			}
			if !stderrors.Is(wrapped, cause) {
				t.Errorf("worker %d: expected errors.Is(wrapped, cause) to be true", i)
			}
			var de *DomainError
			if !stderrors.As(wrapped, &de) {
				t.Errorf("worker %d: expected errors.As to extract *DomainError", i)
				return
			}
			if de.Kind != KindNotFound || de.Code != CodeNotFound || de.Domain != DomainCommon {
				t.Errorf("worker %d: unexpected metadata %+v", i, de)
			}
		}()
	}
	wg.Wait()
	if ErrNotFound.Unwrap() != nil {
		t.Fatalf("shared sentinel ErrNotFound was mutated: Unwrap()=%v", ErrNotFound.Unwrap())
	}
}

func TestDomainErrorKindAndMessageOverride(t *testing.T) {
	err := ErrValidation.WithMessage("端口范围无效")
	if !stderrors.Is(err, ErrValidation) {
		t.Fatalf("expected WithMessage result to match ErrValidation via errors.Is")
	}
	if err.Error() != "端口范围无效" {
		t.Fatalf("got message %q, want %q", err.Error(), "端口范围无效")
	}
	if err.Kind != KindValidation {
		t.Fatalf("got kind %q, want %q", err.Kind, KindValidation)
	}
	if ErrValidation.Error() == "端口范围无效" {
		t.Fatalf("shared sentinel ErrValidation message was mutated")
	}
}
