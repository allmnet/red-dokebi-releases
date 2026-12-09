(() => {
    type Step = {
        id: string;
        role: 'think' | 'act' | 'verify';
        agentId: number;
        label: string;
        instruction?: string;
        enabled?: boolean;
        maxLoops?: number;
        maxRetries?: number;
    };
    type EditorState = {
        steps: Step[];
        agents: Array<{ id: number; name: string }>;
        maxLoops: number;
    };

    const editorApi = window.redDokebi;
    let state: EditorState = { steps: [], agents: [], maxLoops: 2 };

    function element<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, text?: string) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function render() {
        const root = document.querySelector('#workflowWindow');
        if (!root) return;
        root.replaceChildren();
        const header = element('header', 'workflow-window-head');
        header.appendChild(element('div', 'workflow-window-title', 'Agent Workflow'));
        const loop = element('label', 'workflow-window-loop');
        loop.appendChild(element('span', undefined, 'Loop'));
        const count = element('input');
        count.type = 'number';
        count.min = '1';
        count.max = '8';
        count.value = String(state.maxLoops);
        count.addEventListener('input', () => {
            state.maxLoops = Math.max(1, Math.min(8, Number(count.value || 1)));
        });
        loop.appendChild(count);
        header.appendChild(loop);
        root.appendChild(header);

        const list = element('div', 'workflow-window-list');
        state.steps.forEach((step, index) => {
            const card = element('section', 'workflow-window-step' + (step.enabled === false ? ' disabled' : ''));
            const top = element('div', 'workflow-window-step-top');
            top.appendChild(element('span', 'workflow-order', String(index + 1)));
            const enabled = element('input');
            enabled.type = 'checkbox';
            enabled.checked = step.enabled !== false;
            enabled.title = '단계 사용';
            enabled.addEventListener('change', () => {
                step.enabled = enabled.checked;
                card.classList.toggle('disabled', !enabled.checked);
            });
            top.appendChild(enabled);
            const role = element('select');
            for (const value of ['think', 'act', 'verify'] as const) {
                const option = element('option', undefined, value.toUpperCase());
                option.value = value;
                option.selected = step.role === value;
                role.appendChild(option);
            }
            role.addEventListener('change', () => { step.role = role.value as Step['role']; });
            top.appendChild(role);
            const agent = element('select');
            for (const profile of state.agents) {
                const option = element('option', undefined, profile.name);
                option.value = String(profile.id);
                option.selected = profile.id === step.agentId;
                agent.appendChild(option);
            }
            agent.addEventListener('change', () => { step.agentId = Number(agent.value); });
            top.appendChild(agent);
            const move = (label: string, delta: number) => {
                const button = element('button', 'workflow-move', label);
                button.type = 'button';
                button.disabled = index + delta < 0 || index + delta >= state.steps.length;
                button.addEventListener('click', () => {
                    const other = index + delta;
                    [state.steps[index], state.steps[other]] = [state.steps[other], state.steps[index]];
                    render();
                });
                top.appendChild(button);
            };
            move('↑', -1);
            move('↓', 1);
            const remove = element('button', 'workflow-remove', '×');
            remove.type = 'button';
            remove.disabled = state.steps.length <= 1;
            remove.addEventListener('click', () => {
                state.steps.splice(index, 1);
                render();
            });
            top.appendChild(remove);
            card.appendChild(top);
            const executionLimits = element('div', 'workflow-step-limits');
            const stepLoops = element('input');
            stepLoops.type = 'number';
            stepLoops.min = '1';
            stepLoops.max = '8';
            stepLoops.value = String(step.maxLoops || 1);
            stepLoops.addEventListener('input', () => { step.maxLoops = Math.max(1, Math.min(8, Number(stepLoops.value || 1))); });
            const stepRetries = element('input');
            stepRetries.type = 'number';
            stepRetries.min = '0';
            stepRetries.max = '3';
            stepRetries.value = String(step.maxRetries || 0);
            stepRetries.addEventListener('input', () => { step.maxRetries = Math.max(0, Math.min(3, Number(stepRetries.value || 0))); });
            const loopLabel = element('label', undefined, 'Step Loop');
            loopLabel.appendChild(stepLoops);
            const retryLabel = element('label', undefined, 'Max Retry');
            retryLabel.appendChild(stepRetries);
            executionLimits.appendChild(loopLabel);
            executionLimits.appendChild(retryLabel);
            card.appendChild(executionLimits);

            const label = element('input');
            label.type = 'text';
            label.className = 'workflow-step-label';
            label.value = step.label;
            label.placeholder = '단계 이름';
            label.addEventListener('input', () => { step.label = label.value; });
            card.appendChild(label);
            const instruction = element('textarea', 'workflow-step-instruction');
            instruction.rows = 5;
            instruction.value = step.instruction || '';
            instruction.placeholder = 'Think / Act / Verify 단계에서 Agent에게 전달할 지시';
            instruction.addEventListener('input', () => { step.instruction = instruction.value; });
            card.appendChild(instruction);
            list.appendChild(card);
        });
        root.appendChild(list);

        const footer = element('footer', 'workflow-window-foot');
        const add = element('button', 'btn', '+ Workflow 단계');
        add.type = 'button';
        add.addEventListener('click', () => {
            state.steps.push({
                id: `step-${Date.now()}`,
                role: 'verify',
                agentId: state.agents[0]?.id || 1,
                label: 'Custom step',
                instruction: 'Complete this step with bounded, evidence-based output.',
                enabled: true,
                maxLoops: 1,
                maxRetries: 0,
            });
            render();
        });
        const save = element('button', 'btn btn-primary', '저장하고 적용');
        save.type = 'button';
        save.addEventListener('click', async () => {
            save.disabled = true;
            const result = await editorApi.saveWorkflowEditor(state);
            save.textContent = result.ok ? '적용됨' : '저장 실패';
            save.disabled = false;
            window.setTimeout(() => { save.textContent = '저장하고 적용'; }, 1200);
        });
        footer.appendChild(add);
        footer.appendChild(element('div', 'spacer'));
        footer.appendChild(save);
        root.appendChild(footer);
    }

    editorApi.onWorkflowEditorInit((next) => {
        state = {
            steps: next.steps.map((step) => ({ ...step })),
            agents: next.agents.map((agent) => ({ ...agent })),
            maxLoops: Math.max(1, Math.min(8, next.maxLoops)),
        };
        document.documentElement.dataset.theme = 'dark';
        render();
    });
})();
