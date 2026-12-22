"use client";

import { useActionState } from "react";
import { decideApproval, type DecisionActionState } from "@/app/actions";

const initialState: DecisionActionState = { message: "" };

export function ApprovalDecisionForm({ approvalId }: { approvalId: string }) {
  const [state, action, pending] = useActionState(decideApproval, initialState);
  return (
    <form action={action} className="decision-actions">
      <input type="hidden" name="approvalId" value={approvalId} />
      <button className="button button-approve" type="submit" name="decision" value="approve" disabled={pending}>
        Approve
      </button>
      <button className="button button-reject" type="submit" name="decision" value="reject" disabled={pending}>
        Reject
      </button>
      {pending ? <span className="action-status" role="status">Saving…</span> : null}
      {state.message ? <span className="action-status" role="status">{state.message}</span> : null}
    </form>
  );
}
