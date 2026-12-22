"use server";

import { requireSession } from "@/lib/require-session";

import { revalidatePath } from "next/cache";
import { createGatewayClient } from "@/lib/gateway";

export interface DecisionActionState {
  message: string;
}

export async function decideApproval(_previous: DecisionActionState, formData: FormData): Promise<DecisionActionState> {
  await requireSession();
  const approvalId = formData.get("approvalId");
  const decision = formData.get("decision");
  if (typeof approvalId !== "string" || !approvalId || (decision !== "approve" && decision !== "reject")) {
    return { message: "Could not read this approval action." };
  }
  const result = await createGatewayClient().decideApproval(approvalId, decision, "dashboard");
  revalidatePath("/approvals");
  if (result.ok) return { message: `Approval ${decision === "approve" ? "approved" : "rejected"}.` };
  if (result.error.kind === "http" && result.error.status === 409) return { message: "This request was already decided. Refresh the queue to see its latest status." };
  return { message: result.error.message };
}
