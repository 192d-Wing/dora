import type { ReactNode } from "react";
import Alert from "@cloudscape-design/components/alert";
import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import Modal, { ModalProps } from "@cloudscape-design/components/modal";
import SpaceBetween from "@cloudscape-design/components/space-between";

/** A dialog with a cancel and a confirm button, which shows the error of a failed try. */
export default function ConfirmModal({
  visible,
  header,
  confirmLabel,
  busy,
  error,
  size,
  onConfirm,
  onDismiss,
  children,
}: Readonly<{
  visible: boolean;
  header: string;
  confirmLabel: string;
  busy: boolean;
  error: string | null;
  size?: ModalProps.Size;
  onConfirm: () => void;
  onDismiss: () => void;
  children: ReactNode;
}>) {
  return (
    <Modal
      visible={visible}
      onDismiss={onDismiss}
      header={header}
      size={size}
      footer={
        <Box float="right">
          <SpaceBetween direction="horizontal" size="xs">
            <Button variant="link" onClick={onDismiss}>Cancel</Button>
            <Button variant="primary" loading={busy} onClick={onConfirm}>{confirmLabel}</Button>
          </SpaceBetween>
        </Box>
      }
    >
      <SpaceBetween size="m">
        {error && <Alert type="error">{error}</Alert>}
        <div>{children}</div>
      </SpaceBetween>
    </Modal>
  );
}
